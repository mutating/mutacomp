"""Confirmed isolate loss and the boundaries of infrastructure retries."""

import asyncio
import gc
import hashlib
import json
import os
import pickle
import shlex
import subprocess
import sys
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import ExitStack, closing, suppress
from contextvars import copy_context
from copy import copy
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from time import perf_counter, sleep
from traceback import clear_frames
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from cantok import ConditionToken, SimpleToken
from throng.errors import (
    CannotCancelNonExistingIsolateError,
    CannotInstallDependencyError,
    InfrastructureError,
    InterruptedChainError,
    InterruptedInstallationError,
    NotSuccessfulRunError,
    PreparationCommandFailedError,
)

from mutacomp import (
    api as api_module,
    isolate as isolate_module,
    manager as manager_module,
)
from mutacomp.api import API, Reply, isolate_observation
from mutacomp.errors import (
    APIError,
    CancellationTimeoutError,
    InvalidTokenError,
    IsolateChainInterruptedError,
    IsolateClosedError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    IsolateUnavailableError,
    MetadataError,
    MutacompError,
    OperationCancelledError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    _CommandUncertainty,
    _IsolateCleanup,
    _LeaseStateUnconfirmedError,
    _LossEvidence,
)
from mutacomp.isolate import (
    MutacompIsolate,
    _addressed_status,
    _CommandStatus,
    _Lease,
    _Pending,
)
from mutacomp.protocol import ISOLATE_LOSS_REASONS, isolate_failure, when
from tests.units.test_execution import result

# Independent golden copy of the remote installation command. It is deliberately not imported from the plugin so a production change cannot silently update these expectations.
PIP_INSTALL_PREFIX = 'python3 -m pip install --break-system-packages -- '


def pip_install(package: str) -> str:
    return PIP_INSTALL_PREFIX + shlex.quote(package)


LIVE_EXPIRY = '2099-01-01T00:00:00Z'
PAST_EXPIRY = '2000-01-01T00:00:00Z'
SERVER_DATE = 'Tue, 08 Dec 2026 12:00:20 GMT'
SUBSECOND_EXPIRY = '2026-12-08T12:00:20.800Z'
EXPECTED_ISOLATE_LOSS_REASONS = (
    'agent_lease_expired', 'agent_quit', 'agent_restarted', 'battery', 'cancellation_failed',
    'cancellation_unconfirmed', 'capacity_reduced', 'cleanup_failed', 'cleanup_unconfirmed',
    'computer_deleted', 'credential_rotated', 'disabled', 'disk_unavailable', 'isolate_lost',
    'lease_expired', 'logout', 'memory_pressure', 'run_timeout', 'sleep', 'snapshot_timeout',
    'thermal', 'user_switched',
)


def isolate_payload(api_stub, status='ready', **fields):
    return {
        'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id,
        'status': status, 'expires_at': LIVE_EXPIRY, **fields,
    }


@pytest.fixture
def tracked_leases(monkeypatch):
    leases = []
    original_start = _Lease.start

    def start(lease):
        leases.append(lease)
        original_start(lease)

    monkeypatch.setattr(_Lease, 'start', start)
    return leases


def test_foreign_process_isolate_operations_and_cleanup_are_local_only(configured, api_stub):
    scope = configured.scope(state=b'state')
    isolate = scope.__enter__()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    original_api = isolate._api
    original_isolate_pid = isolate._pid
    closed = []
    isolate._api = SimpleNamespace(close=lambda: closed.append('api'))
    isolate._pid = original_isolate_pid + 1
    try:
        for operation in (
            lambda: isolate.run('work'), isolate.read, isolate.get_benchmarks,
            lambda: isolate.install('package'),
        ):
            closed.clear()
            with pytest.raises(IsolateClosedError):
                operation()
            assert closed == ['api']
        lease = isolate._lease
        original_pid = lease._pid
        lease._pid = original_pid + 1
        try:
            lease.delete()
        finally:
            lease._pid = original_pid
        isolate.kill()
        scope.__exit__(None, None, None)
        assert closed
        assert not any(request.method == 'DELETE' and request.url.path == path for request in api_stub.requests)
    finally:
        isolate._api = original_api
        isolate._pid = original_isolate_pid
        isolate._closed = False
        isolate.kill()


def test_scope_cleanup_in_a_foreign_process_does_not_delete_the_parent_isolate(configured, api_stub):
    scope = configured.scope(state=b'state')
    isolate = scope.__enter__()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    original_api = isolate._api
    original_work = isolate._callback_work
    original_isolate_pid = isolate._pid
    closed = []
    isolate._api = SimpleNamespace(close=lambda: closed.append('api'))
    isolate._callback_work = None
    isolate._pid = original_isolate_pid + 1
    try:
        scope.__exit__(None, None, None)
        assert closed == ['api']
        assert not any(request.method == 'DELETE' and request.url.path == path for request in api_stub.requests)
    finally:
        isolate._api = original_api
        isolate._callback_work = original_work
        isolate._pid = original_isolate_pid
        isolate._closed = False
        isolate.kill()


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
def test_forked_child_does_not_touch_the_parent_isolate(configured, api_stub):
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
                    outcome = 'closed'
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


class WatchedToken(SimpleToken):
    def __init__(self):
        super().__init__()
        self.checks = 0

    def __bool__(self):
        self.checks += 1
        return super().__bool__()


def test_non_utf8_command_is_rejected_before_submission(configured, api_stub):
    token = WatchedToken()
    with configured.scope as isolate:
        with pytest.raises(UnicodeEncodeError):
            isolate.run('\ud800', token=token)
        assert token.checks == 0
        assert not isolate._lease.stop.is_set()
        assert isolate._lease._error is None
        assert isolate.run('valid').success
    commands = [request for request in api_stub.requests if request.method == 'POST' and request.url.path.endswith('/commands')]
    assert [request.content for request in commands] == [b'{"command":"valid","shell":false,"cwd":".","env":{},"timeout_seconds":3600}']


@pytest.mark.parametrize(('field', 'value'), [
    ('cwd', '\ud800'), ('image', '\ud800'), ('env', {'KEY': '\ud800'}), ('env', {'\ud800': 'value'}),
])
def test_non_utf8_settings_are_rejected_before_submission(field, value, configured):
    with configured.scope as isolate:
        original = getattr(configured.settings, field)
        configured.settings.__values__[field] = value
        try:
            token = WatchedToken()
            with pytest.raises(UnicodeEncodeError):
                isolate.run('valid', token=token)
            assert token.checks == 0
            assert not isolate._lease.stop.is_set()
            assert isolate._lease._error is None
        finally:
            configured.settings.__values__[field] = original
        assert isolate.run('valid').success


def test_command_watchdog_deadline_uses_the_latest_server_clock_bound(configured, api_stub, monkeypatch):
    configured.settings.command_timeout = 1
    configured.settings.retry_attempts = 1
    isolate_id = api_stub.isolate_id
    command_id = api_stub.command_id
    api_stub.routes['POST', f'/v1/isolates/{isolate_id}/commands'] = lambda _request: httpx.Response(
        202, headers={'Date': SERVER_DATE},
        json={'id': command_id, 'isolate_id': isolate_id, 'status': 'queued', 'queued_deadline': '2026-12-08T12:00:20.050Z'},
    )
    remaining = []
    original_set_pending = _Lease.set_pending

    def record(lease, pending):
        if pending is not None:
            remaining.append(pending.deadline - isolate_module.time.perf_counter())
        return original_set_pending(lease, pending)

    monkeypatch.setattr(_Lease, 'set_pending', record)
    with configured.scope as isolate:
        assert isolate.run('work').success
    assert len(remaining) == 1
    assert 0.8 < remaining[0] < 1.5


def test_command_watchdog_honors_deadlines_independently_of_poll_interval(configured, api_stub):
    configured.settings.poll_interval = 5
    configured.settings.command_timeout = 1
    configured.settings.cancellation_timeout = 0.05
    configured.settings.retry_attempts = 1
    first = api_stub.isolate_id
    command_id = api_stub.command_id
    cancels = []

    def submit(_request):
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': first, 'status': 'queued',
            'queued_deadline': datetime.now(timezone.utc).isoformat(),
        })

    def results(_request):
        return httpx.Response(200, json=[{
            'id': command_id, 'isolate_id': first, 'status': 'running', 'cancel_reason': None,
        }])

    def cancel(_request):
        cancels.append(command_id)
        return httpx.Response(202, json=[{
            'id': command_id, 'isolate_id': first, 'status': 'cancel_requested',
        }])

    api_stub.routes['POST', f'/v1/isolates/{first}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = results
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    started = perf_counter()
    with configured.scope as isolate, pytest.raises(CancellationTimeoutError):
        isolate.run('work')
    assert perf_counter() - started < 2.5
    assert cancels


def test_shared_callback_uncertainty_clears_after_it_finishes():
    callback = _CommandUncertainty(unconfirmed=True)
    first = _CommandUncertainty(callbacks=frozenset((callback,)))
    second = _CommandUncertainty(callbacks=frozenset((callback,)))
    work = _CommandUncertainty(callbacks=frozenset((first, second)))
    assert work.has_unconfirmed()

    callback.unconfirmed = False
    assert not work.has_unconfirmed()


@pytest.mark.parametrize('copying', [False, True])
def test_compaction_preserves_settled_uncertainty_for_concurrent_readers(copying, monkeypatch):
    source = _CommandUncertainty(callbacks=frozenset((_CommandUncertainty(unconfirmed=True),)))
    getter = _CommandUncertainty.__getattribute__
    armed = True

    def compact_during_read(instance, name):
        nonlocal armed
        value = getter(instance, name)
        if instance is source and name == 'unconfirmed' and armed:
            armed = False
            source.compact()
        return value

    monkeypatch.setattr(_CommandUncertainty, '__getattribute__', compact_during_read)
    if copying:
        copy_of_source = _CommandUncertainty()
        copy_of_source.include(source)
        assert copy_of_source.has_unconfirmed()
    else:
        assert source.has_unconfirmed()


def test_an_additional_token_poll_keeps_previously_completed_callback_work(configured, api_stub):
    observations = []

    def check():
        observations.append(pending.callback_uncertainty.has_unconfirmed(include_active=False))
        if len(observations) == 1:
            isolate_module._CallbackCommands.current().completed_command = True
        return False

    pending = isolate_module._Pending(api_stub.command_id, ConditionToken(check, caching=False, suppress_exceptions=False))
    with configured.scope(state=b'state') as isolate, isolate._lease.lock:
        isolate._lease.pending = pending
        try:
            for _ in range(2):
                assert isolate._lease._poll_token() == (pending, False)
        finally:
            isolate._lease.pending = None
    assert observations == [False, True]
    assert pending.callback_uncertainty.has_unconfirmed()


def test_repeated_token_polls_do_not_keep_empty_effect_records(configured, api_stub):
    token = ConditionToken(lambda: False, caching=False, suppress_exceptions=False)
    pending = isolate_module._Pending(api_stub.command_id, token)
    with configured.scope(state=b'state') as runner, runner._lease.lock:
        lease = runner._lease
        lease.pending = pending
        try:
            for _ in range(128):
                assert lease._poll_token() == (pending, False)
        finally:
            lease.pending = None

    assert not pending.callback_uncertainty.callbacks


def test_definitive_delete_rejection_records_no_send_time(configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(404)
    isolate = configured.get(b'state')
    try:
        with pytest.raises(APIError):
            isolate._lease.delete()
        lease = isolate._lease
        assert lease._delete_started_at is None
        receipt = _CommandStatus('completed', 'isolate_deleted', perf_counter(), None, False, None, True)
        assert isinstance(lease.command_loss(receipt), IsolateLostError)
    finally:
        with suppress(Exception):
            isolate.kill()


def test_provisioning_conflict_does_not_prove_lease_expiry(configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub))
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(
        409, headers={'Date': SERVER_DATE}, json={'detail': 'Isolate is not ready'},
    )
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'provisioning'),
    )
    with configured.scope as isolate, pytest.raises(APIError) as caught:
        isolate.run('work')
    assert type(caught.value) is APIError


def test_accepted_renewal_supersedes_an_earlier_observed_lease(configured, api_stub):
    observed_expiry = '2099-01-02T00:00:00Z'
    renewed_expiry = '2099-01-03T00:00:00Z'
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(
        200, json=isolate_payload(api_stub, expires_at=renewed_expiry),
    )
    with configured.scope as isolate:
        lease = isolate._lease
        sent = perf_counter()
        observation = isolate_observation(
            Reply(b'{}', {}, sent, sent, sent, sent),
            {'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id, 'status': 'ready', 'expires_at': observed_expiry},
        )
        lease.observe_state(observation)
        assert lease._observed_lease is not None
        lease._renew()
        assert lease.expires_at == when(renewed_expiry)
        assert lease._observed_lease is None
        lease.renew_at = float('inf')
        lease.deadline = perf_counter() - 1
        assert lease.stop.wait(3)
        failure = lease.failure
        assert isinstance(failure, IsolateLeaseExpiredError)
        assert not isinstance(failure, _LeaseStateUnconfirmedError)


def test_lease_expiry_equal_to_server_date_is_confirmed():
    expiry = when('2026-12-08T12:00:20.000Z')
    sent, received = perf_counter(), perf_counter() + 0.01
    reply = Reply(b'{}', {'date': 'Tue, 08 Dec 2026 12:00:20 GMT'}, sent, received, received, sent)
    observation = isolate_observation(reply, {
        'id': '00000000-0000-0000-0000-000000000001',
        'computer_id': '00000000-0000-0000-0000-000000000002',
        'status': 'ready',
        'expires_at': expiry.isoformat().replace('+00:00', 'Z'),
    })
    assert observation.expiry is not None
    assert observation.expiry.expires_at == expiry


def test_lease_expiry_confirmation_includes_the_exact_boundary():
    moment = datetime(2026, 12, 8, 12, 0, 20, tzinfo=timezone.utc)
    expiry = IsolateLeaseExpiredError('The isolate lease expired.')
    expiry._lease_expires_at = moment
    assert expiry._confirms_expired_by(moment) is True
    assert expiry._confirms_expired_by(None) is False


def test_contradicting_terminal_result_fails_the_lease(configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(202, json={
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id,
        'status': 'cancelled', 'cancel_reason': 'user', 'queued_deadline': LIVE_EXPIRY,
    })
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub)
    with configured.scope(state=b'state') as isolate:
        with pytest.raises(ProtocolError, match='contradicts'):
            isolate.run('work')
        assert isolate._lease.stop.is_set()
        failure = isolate._lease.failure
        assert type(failure) is ProtocolError
        assert str(failure) == 'The result contradicts the confirmed terminal command status.'


def test_timeout_before_dispatch_requires_explicit_non_dispatch_evidence(configured, api_stub):
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        sent = perf_counter()
        reply = Reply(b'{}', {}, sent, sent, sent, sent)
        payload = {
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'timed_out',
            'cancel_reason': 'timeout', 'cancel_requested_at': None, 'timeout_seconds': 1,
            'finished_at': '2026-12-08T12:00:21.000Z',
        }
        unknown = _addressed_status(payload, reply, None)
        assert unknown.dispatched is None
        pending = _Pending(api_stub.command_id, SimpleToken())
        pending.terminal_status = unknown
        assert lease.timed_out_before_dispatch(pending) is False
        explicit = _addressed_status({**payload, 'dispatched_at': None, 'started_at': None}, reply, None)
        assert explicit.dispatched is False
        pending.terminal_status = explicit
        assert lease.timed_out_before_dispatch(pending) is True


def test_command_status_merge_preserves_unknown_cancellation_reporting(configured, api_stub):
    command_id = api_stub.command_id
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': command_id, 'isolate_id': api_stub.isolate_id, 'status': 'timed_out', 'cancel_reason': 'timeout',
        'started_at': '2026-12-08T12:00:20.000Z', 'finished_at': '2026-12-08T12:00:21.000Z',
    }])
    api_stub.routes['GET', f'/v1/commands/{command_id}'] = lambda _request: httpx.Response(200, json={
        'id': command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed',
    })
    with configured.scope(state=b'state') as isolate:
        merged = isolate._lease.command_status(command_id)
    assert merged is not None
    assert merged.cancellation_reported is None


def test_inferred_expiry_survives_a_live_observation_before_cleanup(configured, api_stub):
    expiry = when('2026-12-08T12:01:00Z')
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        lease.expires_at = expiry
        recorded = IsolateLeaseExpiredError('The worker noticed the local deadline.')
        recorded._evidence = _LossEvidence.LEASE_DEADLINE
        recorded._lease_expires_at = expiry
        lease._error = recorded
        sent = perf_counter()
        reply = Reply(b'{}', {'date': SERVER_DATE}, sent, sent, sent, sent)
        observation = isolate_observation(reply, {
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id,
            'status': 'ready', 'expires_at': expiry.isoformat().replace('+00:00', 'Z'),
        })
        lease._retain_lease_observation(observation)
        failure = lease.failure
    assert type(failure) is IsolateLeaseExpiredError
    assert failure._evidence == _LossEvidence.LEASE_DEADLINE


def test_confirmed_expiry_survives_a_different_live_observation(configured, api_stub):
    expiry = when('2026-12-08T12:01:00Z')
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        lease.expires_at = when('2026-12-08T12:00:00Z')
        recorded = IsolateLeaseExpiredError('The API confirmed this lease expiry.')
        recorded._lease_expires_at = lease.expires_at
        lease._error = recorded
        sent = perf_counter()
        reply = Reply(b'{}', {'date': SERVER_DATE}, sent, sent, sent, sent)
        observation = isolate_observation(reply, {
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id,
            'status': 'ready', 'expires_at': expiry.isoformat().replace('+00:00', 'Z'),
        })
        lease._retain_lease_observation(observation)
        failure = lease.failure
    assert type(failure) is IsolateLeaseExpiredError
    assert failure._evidence == _LossEvidence.CONFIRMED_LEASE_EXPIRY


def test_after_expiry_observation_with_a_different_lease_is_unconfirmed(configured, api_stub):
    previous = when('2026-12-08T12:00:00Z')
    observed = when('2026-12-08T12:01:00Z')
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        lease.expires_at = observed
        lease._lease_received_at = perf_counter() + 1000
        recorded = IsolateLeaseExpiredError('The worker noticed the local deadline.')
        recorded._evidence = _LossEvidence.LEASE_DEADLINE
        recorded._lease_expires_at = previous
        lease._error = recorded
        sent = perf_counter()
        reply = Reply(b'{}', {'date': 'Tue, 08 Dec 2026 12:02:00 GMT'}, sent, sent, sent, sent)
        observation = isolate_observation(reply, {
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id,
            'status': 'ready', 'expires_at': observed.isoformat().replace('+00:00', 'Z'),
        })
        lease._retain_lease_observation(observation, after_expiry=True)
        failure = lease.failure
    assert type(failure) is _LeaseStateUnconfirmedError


def test_inflight_status_reason_is_not_cancellation_evidence():
    sent = perf_counter()
    reply = Reply(b'{}', {}, sent, sent, sent, sent)
    status = _addressed_status({
        'id': '00000000-0000-0000-0000-000000000001',
        'isolate_id': '00000000-0000-0000-0000-000000000002',
        'status': 'running', 'cancel_reason': 'user',
    }, reply, None)
    assert status is not None
    assert status.cancellation_reported is False
    assert status.user_cancelled_at is None
    requested = _addressed_status({
        'id': '00000000-0000-0000-0000-000000000001',
        'isolate_id': '00000000-0000-0000-0000-000000000002',
        'status': 'cancel_requested', 'cancel_reason': 'timeout',
    }, reply, None)
    assert requested is not None
    assert requested.cancellation_reported is False
    assert requested.user_cancelled_at is None


def test_isolate_deleted_cancellation_is_not_attributed_to_the_token(configured, api_stub):
    token = SimpleToken()
    cancel_submitted = threading.Event()

    def cancel(_request):
        cancel_submitted.set()
        return httpx.Response(202, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancel_requested',
        }])

    def poll(_request):
        token.cancel()
        assert cancel_submitted.wait(2)
        return result(api_stub, 'cancelled', returncode=None, error='isolate_deleted')

    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id,
        'status': 'cancelled', 'cancel_reason': 'isolate_deleted',
    }])
    with configured.scope as isolate:
        isolate._lease._delete_started_at = 0.0
        isolate._lease._delete_done.set()
        output = isolate.run('work', token=token)
    assert output.status == 'cancelled'
    assert not output.killed_by_token


def test_zero_command_timeout_keeps_cancellation_reporting_uncertain():
    sent = perf_counter()
    reply = Reply(b'{}', {}, sent, sent, sent, sent)
    status = _addressed_status({
        'id': '00000000-0000-0000-0000-000000000001',
        'isolate_id': '00000000-0000-0000-0000-000000000002',
        'status': 'timed_out', 'cancel_reason': 'timeout',
        'cancel_requested_at': '2026-12-08T12:00:20.000Z', 'timeout_seconds': 0,
        'started_at': '2026-12-08T12:00:19.000Z',
    }, reply, None)
    assert status is not None
    assert status.cancellation_reported is None
    assert status.timeout_cancel_requested_at == when('2026-12-08T12:00:20.000Z')


def test_finished_before_inferred_expiry_is_strict(configured):
    moment = when('2026-12-08T12:00:20.000Z')
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        recorded = IsolateLeaseExpiredError('The worker noticed the local deadline.')
        recorded._evidence = _LossEvidence.LEASE_DEADLINE
        recorded._lease_expires_at = moment
        lease._error = recorded
        assert lease.finished_before_inferred_expiry('2026-12-08T12:00:19.999Z') is True
        assert lease.finished_before_inferred_expiry(moment.isoformat()) is False
        assert lease.finished_before_inferred_expiry('2026-12-08T12:00:20.001Z') is False


def test_dated_observation_does_not_reschedule_from_a_cached_clock(configured, api_stub, monkeypatch):
    scheduled = []
    sent = perf_counter()
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        monkeypatch.setattr(lease, '_schedule_renewal', lambda reply, payload: scheduled.append((reply, payload)))
        clock_reply = Reply(b'{}', {'date': 'Tue, 08 Dec 2026 12:00:00 GMT'}, sent, sent, sent, sent)
        lease.server_clock = clock_reply.server_clock()
        lease.expires_at = when('2026-12-08T12:00:00Z')
        reply = Reply(b'{}', {'date': 'Tue, 08 Dec 2026 12:01:00 GMT'}, sent, sent, sent, sent)
        observation = isolate_observation(reply, {
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id, 'status': 'ready',
            'expires_at': '2026-12-08T12:00:30Z',
        })
        assert observation.lease_live is False
        assert observation.renewed is False
        lease._schedule_observed_renewal(observation)
    assert scheduled == []


def test_elapsed_command_deadline_clamps_result_polling(configured, api_stub):
    class RecordingWait:
        def __init__(self):
            self.event = threading.Event()
            self.timeouts = []

        def wait(self, timeout=None):
            self.timeouts.append(timeout)
            return self.event.wait(timeout)

    polls = []

    def results(_request):
        polls.append(api_stub.command_id)
        if len(polls) == 1:
            return httpx.Response(200, json=[{
                'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'running', 'result': None,
            }])
        return result(api_stub)

    api_stub.routes['POST', '/v1/commands/results'] = results
    configured.settings.poll_interval = 5.0
    with configured.scope as isolate:
        pending = _Pending(api_stub.command_id, SimpleToken())
        pending.deadline = perf_counter() - 1
        pending.changed = RecordingWait()
        assert isolate._await_command(pending)[0] == 'completed'
    assert pending.changed.timeouts
    assert all(timeout is not None and 0 < timeout <= 0.01 for timeout in pending.changed.timeouts)


def test_result_poll_outlives_a_refused_deadline_cancellation(configured, api_stub):
    """A deadline cancellation refused by the API must not fail a still-working result poll."""
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'running', 'result': None,
    }])
    with configured.scope as isolate:
        pending = _Pending(api_stub.command_id, SimpleToken())
        pending.cancel_error = ServerUnavailableError('The cancellation was refused.', 503)
        pending.cancel_source = 'deadline'
        pending.changed.set()  # The worker's refusal wake-up; the discard must consume it.
        isolate._lease.set_pending(pending)
        reply, failure = isolate._poll_outcome(
            'POST', 'commands/results', payload={'ids': [pending.identifier]}, pending=pending,
        )
        assert failure is None
        assert reply is not None
        assert not pending.changed.is_set()
        started = perf_counter()
        assert not pending.changed.wait(0.05)
        assert perf_counter() - started >= 0.04
    assert any(request.url.path == '/v1/commands/results' for request in api_stub.requests)


def test_recorded_lease_failure_is_not_discarded_by_a_refused_deadline_cancellation(configured, api_stub):
    """A real lease failure must fail closed even when a deadline cancellation was also refused."""
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'running', 'result': None,
    }])
    with configured.scope as isolate:
        pending = _Pending(api_stub.command_id, SimpleToken())
        pending.cancel_error = ServerUnavailableError('The cancellation was refused.', 503)
        pending.cancel_source = 'deadline'
        isolate._lease.set_pending(pending)
        isolate._lease.fail(ServerUnavailableError('The lease renewal was refused.', 503), from_worker=True)
        reply, failure = isolate._poll_outcome(
            'POST', 'commands/results', payload={'ids': [pending.identifier]}, pending=pending,
        )
        assert failure is not None
        assert reply is not None


def test_timeout_cancellation_observation_keeps_the_latest_timestamp():
    pending = _Pending('command', SimpleToken())
    first = _CommandStatus('timed_out', 'timeout', 1.0, None, True, datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc), True)
    second = _CommandStatus('timed_out', 'timeout', 2.0, None, True, datetime(2026, 12, 8, 12, 0, 1, tzinfo=timezone.utc), True)
    pending.observe_cancellation(first)
    pending.observe_cancellation(second)
    assert pending.timeout_cancel_requested_at == second.timeout_cancel_requested_at


def test_equal_evidence_loss_keeps_the_first_diagnosis(configured):
    first = IsolateLeaseExpiredError('The first lease expiry was confirmed.')
    first._lease_expires_at = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
    second = IsolateLeaseExpiredError('A later same-evidence observation arrived.')
    second._lease_expires_at = datetime(2026, 12, 8, 13, 0, 0, tzinfo=timezone.utc)
    with configured.scope(state=b'state') as isolate:
        isolate._lease.fail(first)
        isolate._lease.fail(second)
        failure = isolate._lease.failure
    assert type(failure) is IsolateLeaseExpiredError
    assert str(failure) == str(first)
    assert failure._lease_expires_at == first._lease_expires_at


def test_simple_token_polling_does_not_open_a_callback_marker(configured, api_stub, monkeypatch):
    pending = isolate_module._Pending(api_stub.command_id, SimpleToken())
    observed = []
    original_check = SimpleToken.__bool__

    with configured.scope(state=b'state') as runner:
        lease = runner._lease

        def observe(token):
            observed.append(lease._checking_token)
            return original_check(token)

        monkeypatch.setattr(SimpleToken, '__bool__', observe)
        with lease.lock:
            lease.pending = pending
            try:
                assert lease._poll_token() == (pending, False)
            finally:
                lease.pending = None
    assert observed == [None]
    assert pending.callback_uncertainty.callback_unconfirmed is False


@pytest.mark.parametrize('rejected', [False, True])
def test_lease_token_records_an_outcome_delegated_to_the_event_loop(rejected, configured, api_stub):
    async def poll_token():
        loop = asyncio.get_running_loop()
        with configured.scope(state=b'state') as publisher:
            api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/commands'] = lambda _: (
                httpx.Response(409, json={'detail': 'Pending command quota exceeded'}) if rejected
                else httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})
            )
            api_stub.isolate_id = str(uuid4())

            async def publish():
                if rejected:
                    with pytest.raises(APIError, match='409'):
                        publisher.run('publish')
                else:
                    assert publisher.run('publish').success

            def check():
                asyncio.run_coroutine_threadsafe(publish(), loop).result(timeout=2)
                return False

            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            pending = isolate_module._Pending(api_stub.command_id, token)
            with configured.scope(state=b'state') as runner:
                def poll():
                    lease = runner._lease
                    with lease.lock:
                        lease.pending = pending
                        try:
                            return lease._poll_token()
                        finally:
                            lease.pending = None

                assert await loop.run_in_executor(None, poll) == (pending, False)
            return pending.callback_uncertainty.has_unconfirmed()

    assert asyncio.run(poll_token()) is not rejected


@pytest.mark.parametrize(('cancellation_first', 'consistent'), [(False, True), (True, True), (False, False)])
def test_terminal_receipts_keep_dispatch_and_cancellation_evidence(cancellation_first, consistent, api_stub):
    command = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'timed_out', 'cancel_reason': 'timeout'}
    reply = Reply(b'', {}, 0, 0, 0, 0)
    cancellation = isolate_module._addressed_status({
        **command, 'status': 'timed_out' if consistent else 'cancelled', 'cancel_requested_at': None,
    }, reply, None)
    dispatch = isolate_module._addressed_status({**command, 'dispatched_at': None, 'started_at': None}, reply, None)
    assert cancellation is not None
    assert dispatch is not None
    pending = isolate_module._Pending(api_stub.command_id, SimpleToken())
    before, after = (cancellation, dispatch) if cancellation_first else (dispatch, cancellation)

    pending.observe_cancellation(before)
    pending.observe_cancellation(after)

    assert pending.terminal_status is not None
    assert pending.terminal_status.dispatched is False
    assert pending.terminal_status.cancellation_reported is (False if consistent else None)
    assert not pending.dispatched


def test_interrupted_result_cleanup_starts_no_additional_reads(configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    identifier = api_stub.command_id
    status = {'id': identifier, 'isolate_id': api_stub.isolate_id, 'status': 'timed_out'}
    timeline = []

    def missing_result(_):
        timeline.append('result')
        return httpx.Response(503)

    def details(_):
        timeline.append('details')
        return httpx.Response(200, json={**status, 'dispatched_at': None, 'started_at': None})

    api_stub.routes.update({
        ('POST', f'/v1/isolates/{api_stub.isolate_id}/commands'): lambda _: httpx.Response(202, json=status),
        ('POST', '/v1/commands/results'): missing_result,
        ('GET', f'/v1/commands/{identifier}'): details,
    })
    with configured.scope(state=b'state') as runner:
        set_pending = _Lease.set_pending

        def interrupt_clear(lease, pending):
            if lease is runner._lease and pending is None:
                timeline.append('interrupt')
                raise KeyboardInterrupt
            set_pending(lease, pending)

        monkeypatch.setattr(_Lease, 'set_pending', interrupt_clear)
        with pytest.raises(KeyboardInterrupt):
            runner.run('collect')

    assert timeline == ['result', 'details', 'interrupt']


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('outcome', ['not-sent', 'lost-after-acceptance', 'rejected-after-acceptance', 'diagnosis-denied'])
def test_later_state_rejection_keeps_earlier_command_acceptance(entrypoint, outcome, configured, api_stub):  # noqa: PLR0915
    configured.settings.retry_attempts = 2
    configured.settings.retry_backoff = 0
    first, replacement = api_stub.isolate_id, str(uuid4())
    keys, executed, allocations = [], [], []
    diagnosis_denied = outcome == 'diagnosis-denied'
    configured.settings.renew_interval = 0.02 if diagnosis_denied else 60
    live_runner = None
    receipt_received = threading.Event()

    class TruncatedReceipt(httpx.SyncByteStream):
        def __iter__(self):
            yield b'{'
            raise httpx.ReadTimeout('The accepted receipt was truncated.')

    def allocate(_):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        isolate_id = request.url.path.split('/')[-2]
        keys.append((isolate_id, request.headers['Idempotency-Key']))
        if isolate_id == first:
            if len(keys) == 1:
                if outcome == 'not-sent':
                    raise httpx.ConnectTimeout('The connection could not be established.', request=request)
                executed.append(isolate_id)
                receipt_received.set()
                return httpx.Response(202, stream=TruncatedReceipt())
            if diagnosis_denied:
                assert live_runner._lease.stop.wait(2)
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        executed.append(isolate_id)
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def inspect(_):
        if diagnosis_denied:
            return httpx.Response(403)
        failed = outcome != 'rejected-after-acceptance'
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(
            SimpleNamespace(isolate_id=first, computer_id=api_stub.computer_id),
            'failed' if failed else 'ready', error='agent_lease_expired' if failed else None,
        ))

    def renew(_):
        expiry = PAST_EXPIRY if receipt_received.is_set() else LIVE_EXPIRY
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        **{('POST', f'/v1/isolates/{isolate_id}/commands'): submit for isolate_id in (first, replacement)},
        ('GET', f'/v1/isolates/{first}'): inspect,
        ('POST', f'/v1/isolates/{first}/renew'): renew,
    })

    def call_manager():
        return getattr(configured, entrypoint)('publish', state=b'state', infrastructure_retries=1)

    def request_retry_after_rejection():
        nonlocal live_runner
        with configured.scope(state=b'state') as isolate:
            live_runner = isolate
            with pytest.raises(PermissionDeniedError if diagnosis_denied else APIError) as denied:
                getattr(isolate, entrypoint)('publish')
            raise InfrastructureError('The caller requests a new lease.') from denied.value

    if outcome == 'not-sent':
        output = call_manager()
        assert (output[0] if entrypoint == 'chain' else output).success
        assert allocations == [first, replacement]
        assert executed == [replacement]
        assert keys[2][1] != keys[0][1]
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            (request_retry_after_rejection if outcome in ('rejected-after-acceptance', 'diagnosis-denied') else call_manager)()
        rejection = caught.value.__cause__.__cause__
        if diagnosis_denied:
            assert isinstance(rejection, PermissionDeniedError)
            rejection = rejection.__cause__
        assert isinstance(rejection, APIError)
        assert rejection.status_code == 409
        assert rejection._earlier_attempt_uncertain
        assert allocations == [first]
        assert executed == [first]
    assert keys[0] == keys[1]


def test_scope_cannot_close_before_entering(configured):
    with pytest.raises(CannotCancelNonExistingIsolateError):
        configured.scope.__exit__(None, None, None)


def test_scope_closes_after_a_circular_explicit_cause(configured, api_stub):
    failure = RuntimeError('A circular cause.')
    failure.__cause__ = failure
    scope = configured.scope(state=b'state')
    with pytest.raises(RuntimeError, match='circular cause') as caught, scope:
        raise failure
    scope.__exit__(None, None, None)

    assert caught.value is failure
    assert all(client.is_closed for client in api_stub.clients)
    assert sum(request.method == 'DELETE' for request in api_stub.requests) == 1


def test_scope_closes_the_isolate_if_diagnostic_lookup_is_interrupted(configured, api_stub, monkeypatch):
    interrupted = KeyboardInterrupt('Interrupted while reading diagnostics.')

    def lookup(*_args):
        raise interrupted

    def execute():
        with configured.scope(state=b'state'):
            pass

    monkeypatch.setattr(manager_module, '_find_scope_failure', lookup)
    with pytest.raises(KeyboardInterrupt) as caught:
        execute()

    assert caught.value is interrupted
    assert any(request.method == 'DELETE' and request.url.path == f'/v1/isolates/{api_stub.isolate_id}' for request in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('owned', [False, True])
def test_scope_with_unconfirmed_allocation_work_preserves_only_its_own_result_without_a_report(owned, configured, monkeypatch):
    get = configured.get

    def allocate(state):
        isolate_module._CallbackCommands.current().uncertainty.unconfirmed = True
        return get(state)

    monkeypatch.setattr(configured, 'get', allocate)
    failure = IsolateLostError('A lease failed outside the scope work.')

    def execute():
        with configured.scope as isolate:
            failure.results = (isolate.run('verify'),)
            if owned:
                isolate._lease.mark_error(failure)
            raise failure

    with pytest.raises(IsolateUnavailableError) as caught:
        execute()

    assert type(caught.value) is IsolateUnavailableError
    assert caught.value.__cause__ is failure
    assert caught.value.results == (failure.results if owned else ())


def test_raw_allocation_also_works_without_a_setup_attempt(configured, api_stub):
    configured.prepare = ['prepare']
    isolate = configured._get(b'state')
    try:
        assert isolate.get_id().endswith(':' + api_stub.isolate_id)
        assert all('/commands' not in request.url.path for request in api_stub.requests)
    finally:
        isolate.kill()
    assert all(client.is_closed for client in api_stub.clients)


def test_isolate_loss_reason_contract_is_complete():
    assert frozenset(EXPECTED_ISOLATE_LOSS_REASONS) == ISOLATE_LOSS_REASONS


@pytest.mark.parametrize('reason', EXPECTED_ISOLATE_LOSS_REASONS)
def test_every_server_loss_reason_maps_to_isolate_lost(reason):
    loss = isolate_failure(reason)
    assert type(loss) is IsolateLostError
    assert reason in str(loss)
    observation = api_module.isolate_observation(Reply(b'', {}, 0.0, 0.0, 0.0, 0.0), {'status': 'destroyed', 'error': reason})
    assert type(observation.loss) is IsolateLostError
    assert reason in str(observation.loss)


@pytest.mark.parametrize('reason', [None, 'unknown', 1, {}])
def test_unknown_or_non_string_loss_reason_is_not_classified(reason):
    assert isolate_failure(reason) is None


@pytest.mark.parametrize(('status', 'reason', 'expected'), [
    ('failed', 'agent_lease_expired', IsolateLostError),
    ('failed', 'isolate_lost', IsolateLostError),
    ('failed', 'lease_expired', IsolateLostError),
    *[('failed', reason, IsolateLostError) for reason in ('run_timeout', 'snapshot_timeout', 'cancellation_unconfirmed', 'cancellation_failed')],
    ('destroying', None, IsolateLostError),
    ('destroyed', None, IsolateLostError),
    ('failed', 'provisioning_timeout', IsolateUnavailableError),
    ('failed', 'create_timeout', IsolateUnavailableError),
    ('failed', {'arbitrary': 'error'}, IsolateUnavailableError),
])
def test_provisioning_uses_the_server_state_and_failure_reason(status, reason, expected, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'provisioning'))
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, status, error=reason))
    with pytest.raises(expected) as caught:
        configured.get(b'state')
    assert type(caught.value) is expected
    assert any(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('source', ['provisioning-poll', 'allocation-replay'])
@pytest.mark.parametrize('status', ['destroying', 'destroyed'])
@pytest.mark.parametrize('reason', [
    'provisioning_timeout', 'agent_lease_expired', None,
    'run_timeout', 'snapshot_timeout', 'cancellation_unconfirmed', 'cancellation_failed',
])
def test_provisioning_distinguishes_failure_from_loss_after_external_delete(source, status, reason, configured, api_stub):
    configured.settings.retry_attempts = 2
    original, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{original}'
    keys = []

    def retired(code):
        return httpx.Response(code, json=isolate_payload(api_stub, status, error=reason))

    def allocate(request):
        key = request.headers['Idempotency-Key']
        keys.append(key)
        if key != keys[0]:
            api_stub.isolate_id = replacement
            return httpx.Response(202, json=isolate_payload(api_stub))
        if source == 'provisioning-poll':
            return httpx.Response(202, json=isolate_payload(api_stub, 'provisioning'))
        if len(keys) == 1:
            raise httpx.ReadTimeout('The allocation acknowledgement was lost.', request=request)
        return retired(202)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = lambda _request: retired(200)
    if reason == 'provisioning_timeout':
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        assert len(set(keys)) == 1
        commands = []
    else:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert len(set(keys)) == 2
        commands = [f'/v1/isolates/{replacement}/commands']
    assert len(keys) == len(set(keys)) + int(source == 'allocation-replay')
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == commands
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('initial_status', ['failed', 'provisioning'])
def test_provisioning_receipt_and_unavailable_poll_keep_distinct_errors(initial_status, configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, json=isolate_payload(api_stub, initial_status, error='agent_lease_expired'),
    )
    api_stub.routes['GET', path] = lambda _request: httpx.Response(503)
    expected = IsolateLostError if initial_status == 'failed' else ServerUnavailableError
    with pytest.raises(expected) as caught:
        configured.get(b'state')
    assert type(caught.value) is expected
    assert sum(r.method == 'GET' and r.url.path == path for r in api_stub.requests) == (2 if initial_status == 'provisioning' else 0)
    assert any(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests)


@pytest.mark.parametrize('first_poll', ['provisioning', 'ready', 503, 403])
@pytest.mark.parametrize('confirmed', [False, True])
def test_provisioning_reconciles_a_renewal_failure_after_an_inflight_poll(first_poll, confirmed, configured, api_stub, tracked_leases):
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    polling = threading.Event()
    gets = []
    allocations = []

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        status = 'ready' if api_stub.isolate_id == replacement_id else 'provisioning'
        return httpx.Response(202, json=isolate_payload(api_stub, status))

    def renew(_request):
        if polling.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub, 'provisioning'))

    def poll(request):
        gets.append(request.url.path)
        if len(gets) == 1:
            polling.set()
            assert tracked_leases[0].stop.wait(2)
            if isinstance(first_poll, int):
                return httpx.Response(first_poll)
            return httpx.Response(200, json=isolate_payload(api_stub, first_poll))
        if confirmed:
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(200, json=isolate_payload(api_stub, 'provisioning'))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = poll
    if confirmed and first_poll != 403:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocations == [first_id, replacement_id]
        assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'/v1/isolates/{replacement_id}/commands']
    else:
        expected = PermissionDeniedError if first_poll == 403 else ServerUnavailableError
        with pytest.raises(expected):
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert allocations == [first_id]
        assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert gets == [path] * (1 if first_poll == 403 else 2 if confirmed else 3)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('poll_failure', 'reason', 'delete_status'), [
    ('unavailable', None, 503), ('unavailable', 'agent_lease_expired', 503), ('timeout', None, 503),
    ('timeout', 'agent_lease_expired', 503), ('forbidden', 'agent_lease_expired', 503), ('unavailable', 'agent_lease_expired', 403),
    *[('unavailable', reason, status) for reason in ('provisioning_timeout', 'provisioning_failed', 'create_timeout') for status in (202, 504)],
])
def test_provisioning_cleanup_can_confirm_loss_before_any_user_command(poll_failure, reason, delete_status, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.operation_timeout = 0.04 if poll_failure == 'timeout' else 2
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    deleting = threading.Event()
    allocations = []
    inspections = []
    confirmed = reason == 'agent_lease_expired'

    def allocate(_request):
        api_stub.isolate_id = next_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub, 'ready' if api_stub.isolate_id == next_id else 'provisioning'))

    def inspect(_request):
        inspections.append(deleting.is_set())
        if deleting.is_set():
            state = 'failed' if confirmed else 'destroying'
            return httpx.Response(200, json=isolate_payload(api_stub, state, error=reason))
        if poll_failure == 'timeout':
            return httpx.Response(200, json=isolate_payload(api_stub, 'provisioning'))
        return httpx.Response(503 if poll_failure == 'unavailable' else 403)

    def delete(_request):
        deleting.set()
        if delete_status == 202:
            return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error=reason))
        return httpx.Response(delete_status)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    verifies_loss = poll_failure != 'forbidden' and delete_status != 403
    if confirmed and verifies_loss:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocations == [first_id, next_id]
        assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'/v1/isolates/{next_id}/commands']
    else:
        expected = {'unavailable': ServerUnavailableError, 'timeout': OperationTimeoutError, 'forbidden': PermissionDeniedError}
        with pytest.raises(expected[poll_failure]):
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert allocations == [first_id]
        assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert inspections.count(True) == int(verifies_loss)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('initial', ['provisioning', 'ready'])
@pytest.mark.parametrize('fresh', ['renewed', 'expired', 'lost', 'failed-unknown', 'failed-then-deleted', 'failed-while-verifying', 'unavailable', 'late-renewal-receipt'])
def test_allocation_does_not_discard_an_isolate_using_a_stale_initial_receipt(initial, fresh, configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expired = '2026-12-08T12:00:20.250Z'
    renewed = '2026-12-08T12:01:00Z'
    date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    verifying = False

    def inspect(_request):
        if fresh == 'lost':
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        if fresh in ('failed-unknown', 'failed-then-deleted') or verifying:
            status = 'failed' if fresh == 'failed-unknown' else 'destroyed'
            reason = 'provisioning_failed' if initial == 'provisioning' else 'cancellation_unconfirmed'
            return httpx.Response(200, json=isolate_payload(api_stub, status, error=reason))
        if fresh == 'unavailable':
            return httpx.Response(503)
        status = initial if fresh == 'failed-while-verifying' else 'ready'
        return httpx.Response(200, headers=date, json=isolate_payload(api_stub, status, expires_at=renewed if fresh == 'renewed' else expired))

    def renew(request):
        nonlocal verifying
        if fresh == 'late-renewal-receipt':
            return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:01:02 GMT'}, json=isolate_payload(api_stub, expires_at=renewed))
        if fresh == 'failed-while-verifying':
            verifying = True
            raise httpx.ReadTimeout('The renewal acknowledgement was lost.', request=request)
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers=date, json=isolate_payload(api_stub, initial, expires_at=expired))
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(
        api_stub, 'destroying', expires_at=renewed if fresh in ('renewed', 'late-renewal-receipt') else expired,
    ))
    if fresh == 'renewed':
        assert configured.run('work', state=b'state', infrastructure_retries=0).success
        assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands']
    else:
        failure = IsolateLostError if initial == 'ready' else IsolateUnavailableError
        expected = {
            'expired': IsolateLeaseExpiredError, 'unavailable': IsolateLeaseExpiredError, 'lost': IsolateLostError,
            'failed-unknown': failure, 'failed-then-deleted': failure, 'failed-while-verifying': failure,
            'late-renewal-receipt': _LeaseStateUnconfirmedError,
        }
        with pytest.raises(expected[fresh]) as caught:
            configured.run('work', state=b'state', infrastructure_retries=0)
        assert type(caught.value) is expected[fresh]
        assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('outcome', 'retries', 'expected'), [
    ('expired', 1, None), ('expired', 0, IsolateLeaseExpiredError), ('live', 1, None),
    ('unavailable', 1, _LeaseStateUnconfirmedError), ('other-without-proof', 1, _LeaseStateUnconfirmedError),
    ('budget-ended', 1, _LeaseStateUnconfirmedError), ('version-changed', 1, _LeaseStateUnconfirmedError),
    (401, 1, InvalidTokenError), (403, 1, PermissionDeniedError), ('canceled', 1, OperationCancelledError),
])
def test_late_initial_renewal_checks_the_current_lease(outcome, retries, expected, configured, api_stub, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.request_timeout = 30
    if outcome == 'budget-ended':
        configured.settings.operation_timeout = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first}'
    original, renewed = '2026-12-08T12:00:19.900Z', '2026-12-08T12:00:30.500Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    allocations, inspected = [], []
    token = SimpleToken()
    delay = 0
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + delay, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        expiry = original if len(allocations) == 1 else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def inspect(_request):
        inspected.append(delay)
        if not delay:
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        if outcome in (401, 403, 'unavailable'):
            return httpx.Response(outcome if isinstance(outcome, int) else 503)
        if outcome == 'version-changed' and len(inspected) > 2:
            return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:40 GMT'}, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:40.400Z'))
        expiry = {'live': '2026-12-08T12:00:40.400Z', 'other-without-proof': '2026-12-08T12:00:31.800Z'}.get(outcome, renewed)
        return httpx.Response(200, headers=late, json=isolate_payload(api_stub, expires_at=expiry))

    def renew(request):
        nonlocal delay
        if not delay:
            delay = 11  # The ten-second lease already expired when the renewal receipt arrived.
            if outcome == 'canceled':
                token.cancel()
            return httpx.Response(200, headers=late, json=isolate_payload(api_stub, expires_at=renewed))
        if outcome == 'other-without-proof':
            raise httpx.ReadError('The next renewal acknowledgement was lost.', request=request)
        if outcome == 'version-changed':
            delay = 20  # The renewal check waited for an in-flight renewal of the lease it read.
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    if expected is None:
        assert configured.run('work', state=b'state', token=token, infrastructure_retries=retries).success
        target = replacement if outcome == 'expired' else first
        assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'/v1/isolates/{target}/commands']
    else:
        with pytest.raises(expected) as caught:
            configured.run('work', state=b'state', token=token, infrastructure_retries=retries)
        assert type(caught.value) is expected
        assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert allocations == ([first, replacement] if outcome == 'expired' and retries else [first])
    assert inspected[0] == 0
    assert (11 in inspected) is (outcome not in ('canceled', 'budget-ended'))


@pytest.mark.parametrize(('followup', 'expected'), [
    ('unavailable', _LeaseStateUnconfirmedError), ('not-provisioned', IsolateUnavailableError),
    ('new-lease-expired', IsolateLeaseExpiredError), ('changed-during-check', _LeaseStateUnconfirmedError),
])
def test_initial_verification_cannot_reassert_expiry_of_a_superseded_lease(followup, expected, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    configured.settings.request_timeout = 30
    path = f'/v1/isolates/{api_stub.isolate_id}'
    original = '2026-12-08T12:00:19.900Z'
    newer = '2026-12-08T12:00:29.750Z'
    initial_date = {'Date': SERVER_DATE}
    inspecting_date = {'Date': 'Tue, 08 Dec 2026 12:00:28 GMT'}
    current_date = {'Date': 'Tue, 08 Dec 2026 12:00:29 GMT'}
    inspections = []
    delay = 0.
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + delay, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    def inspect(request):
        nonlocal delay
        inspections.append(request)
        if len(inspections) == 1:
            delay = 8.7
            expiry = original if followup == 'changed-during-check' else newer
            return httpx.Response(200, headers=inspecting_date, json=isolate_payload(api_stub, 'provisioning', expires_at=expiry))
        if followup == 'unavailable':
            return httpx.Response(503)
        if followup == 'not-provisioned':
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='provisioning_timeout', expires_at=newer))
        return httpx.Response(200, headers=current_date, json=isolate_payload(api_stub, 'provisioning', expires_at=newer))

    def renew(_request):
        nonlocal delay
        delay = 8.8 if followup in ('unavailable', 'not-provisioned') else 9.8
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers=initial_date, json=isolate_payload(api_stub, 'provisioning', expires_at=original),
    )
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(503)
    with pytest.raises(expected) as caught:
        configured.run('not submitted', state=b'state', infrastructure_retries=int(followup != 'new-lease-expired'))
    assert type(caught.value) is expected
    assert len(inspections) == (3 if followup in ('unavailable', 'changed-during-check') else 2)
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)


@pytest.mark.parametrize('status', ['provisioning', 'ready'])
def test_provisioning_poll_can_independently_confirm_expiry(status, configured, api_stub):
    configured.settings.operation_timeout = 0.2
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, json=isolate_payload(api_stub, 'provisioning', expires_at=SUBSECOND_EXPIRY),
    )
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub, status, expires_at=SUBSECOND_EXPIRY),
    )
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
    with pytest.raises(IsolateLeaseExpiredError):
        configured.get(b'state')
    assert sum(r.method == 'GET' and r.url.path == path for r in api_stub.requests) == 3
    assert any(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests)


@pytest.mark.parametrize(('phase', 'retirement', 'receipt', 'expected'), [
    *[(phase, retirement, receipt, expected) for phase in ('allocation', 'provisioning', 'provisioning-ready')
      for retirement, receipt, expected in (
        ('same', 'body', IsolateLeaseExpiredError), ('same', 'empty', IsolateLeaseExpiredError), ('same', 'lost', IsolateLeaseExpiredError),
        ('lost', 'body', IsolateLostError), ('lost', 'empty', IsolateLostError),
        ('live', 'body', _LeaseStateUnconfirmedError), ('near', 'body', _LeaseStateUnconfirmedError), ('near', 'no-date', _LeaseStateUnconfirmedError),
        ('near', 'empty', _LeaseStateUnconfirmedError), ('near', 'lost', _LeaseStateUnconfirmedError),
        (401, 'body', InvalidTokenError), (403, 'body', PermissionDeniedError), (401, 'empty', InvalidTokenError), (403, 'lost', PermissionDeniedError),
      )],
    *[(phase, 'provisioning-timeout', receipt, IsolateUnavailableError)
      for phase in ('allocation', 'provisioning') for receipt in ('body', 'empty', 'external', 'unsent')],
])
def test_allocation_uses_retirement_evidence_when_its_lease_looks_expired(phase, retirement, receipt, expected, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.request_timeout = 30
    path = f'/v1/isolates/{api_stub.isolate_id}'
    started = threading.Event()
    deleted = threading.Event()
    expired = '2026-12-08T12:00:30.500Z'
    initial = expired if phase == 'allocation' else SUBSECOND_EXPIRY
    late = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    delay = 0
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + delay, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    def retired_response(success):
        if isinstance(retirement, int):
            return httpx.Response(retirement)
        version = {'live': '2026-12-08T12:00:40.400Z', 'near': '2026-12-08T12:00:31.300Z'}.get(retirement, expired)
        reason = 'provisioning_timeout' if retirement == 'provisioning-timeout' else None
        if retirement == 'lost':
            reason = 'Cleanup of another sandbox failed.' if phase == 'provisioning-ready' else 'agent_lease_expired'
        status = 'destroyed' if receipt in ('external', 'unsent') else 'destroying'
        return httpx.Response(success, headers={} if receipt == 'no-date' else late, json=isolate_payload(
            api_stub, status, expires_at=version, error=reason, destroyed_at='2026-12-08T12:00:30.100Z' if status == 'destroyed' else None,
        ))

    def inspect(_request):
        if deleted.is_set():
            return retired_response(200)
        if phase != 'allocation' and not started.is_set():
            started.set()
            assert tracked_leases[0].stop.wait(2)
        return httpx.Response(503)

    def renew(_request):
        nonlocal delay
        assert started.wait(2)
        delay = 11  # A successful renewal can reach the client after its ten-second lease.
        status = 'ready' if phase == 'provisioning-ready' else 'provisioning'
        return httpx.Response(200, headers=late, json=isolate_payload(api_stub, status, expires_at=expired))

    def delete(request):
        deleted.set()
        if receipt == 'lost':
            raise httpx.ReadError('Deletion was committed but its acknowledgement was lost.', request=request)
        if receipt == 'unsent':
            raise httpx.ConnectTimeout('The deletion request did not leave the client.', request=request)
        if receipt == 'empty':
            return httpx.Response(202)
        return retired_response(202)

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers=late if phase == 'allocation' else {'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'provisioning', expires_at=initial),
    )
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    with pytest.raises(expected) as caught:
        configured.get(b'state')
    assert type(caught.value) is expected
    failures = [type(lease.failure) for lease in tracked_leases]
    assert failures == ([] if phase == 'allocation' else [expected])
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('entrypoint', ['get', 'run'])
@pytest.mark.parametrize('order', ['expiry-first', 'observation-first'])
@pytest.mark.parametrize(('observation', 'expected'), [
    ('same', IsolateLeaseExpiredError), ('renewed', _LeaseStateUnconfirmedError), ('provisioning-timeout', IsolateUnavailableError),
    ('timeout-same-lease', IsolateUnavailableError),
])
def test_provisioning_keeps_evidence_seen_in_its_outstanding_read(entrypoint, order, observation, expected, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first}'
    expiry = '2026-12-08T12:00:20.300Z'
    newer_expiry = '2026-12-08T12:00:21.250Z'
    release_worker = threading.Event()
    allocations = []
    run_worker = _Lease._run
    observe_state = _Lease.observe_state

    def delayed_worker(lease):
        if lease.isolate_id == first:
            assert release_worker.wait(2)
        run_worker(lease)

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == replacement:
            return httpx.Response(202, json=isolate_payload(api_stub))
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'provisioning', expires_at=expiry))

    def await_old_deadline(lease):
        sleep(max(0, lease.deadline - perf_counter()) + 0.02)
        release_worker.set()
        assert lease.stop.wait(2)

    def observe_before_worker(lease, state, **kwargs):
        current = observe_state(lease, state, **kwargs)
        if order == 'observation-first' and lease.isolate_id == first and not release_worker.is_set():
            await_old_deadline(lease)
        return current

    def inspect(_request):
        if release_worker.is_set():
            return httpx.Response(503)
        if order == 'expiry-first':
            await_old_deadline(tracked_leases[0])
        failed = observation in ('provisioning-timeout', 'timeout-same-lease')
        status = 'failed' if failed else 'ready' if observation == 'renewed' else 'provisioning'
        version = expiry if observation in ('same', 'timeout-same-lease') else newer_expiry
        headers = {} if observation == 'renewed' else {'Date': SERVER_DATE}
        return httpx.Response(200, headers=headers, json=isolate_payload(
            api_stub, status, expires_at=version,
            error='provisioning_timeout' if failed else None,
        ))

    monkeypatch.setattr(_Lease, '_run', delayed_worker)
    monkeypatch.setattr(_Lease, 'observe_state', observe_before_worker)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202)

    def invoke():
        if entrypoint == 'get':
            return configured.get(b'state')
        return configured.run('work', state=b'state', infrastructure_retries=1)

    if entrypoint == 'run' and observation == 'same':
        assert invoke().success
        assert allocations == [first, replacement]
    else:
        with pytest.raises(expected) as caught:
            invoke()
        assert type(caught.value) is expected
        assert allocations == [first]
    assert not any(r.url.path == f'{path}/commands' for r in api_stub.requests)


@pytest.mark.parametrize('lease_read', ['older', 'same', 'later'])
def test_provisioning_read_overlapping_renewal_preserves_a_later_lease(lease_read, configured, api_stub, tracked_leases, monkeypatch):
    configured.settings.retry_attempts = 1
    configured.settings.request_timeout = 20
    first, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first}'
    initial, renewed = '2026-12-08T12:00:20.800Z', '2026-12-08T12:00:30.150Z'
    versions = {'older': initial, 'same': renewed, 'later': '2026-12-08T12:00:30.700Z'}
    headers = {'Date': SERVER_DATE}
    release_worker = threading.Event()
    allocations, reads = [], []
    run_worker, finish_setup = _Lease._run, isolate_module.MutacompIsolate._finish_setup
    delay = 0.
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + delay, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    def delayed_worker(lease):
        if lease.isolate_id == first:
            assert release_worker.wait(2)
        run_worker(lease)

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == replacement:
            return httpx.Response(202, json=isolate_payload(api_stub))
        return httpx.Response(202, headers=headers, json=isolate_payload(api_stub, 'provisioning', expires_at=initial))

    def inspect(request):
        nonlocal delay
        reads.append(request)
        if len(reads) > 1:
            return httpx.Response(503)
        delay = 0.15
        tracked_leases[0]._renew()
        delay = 9.7 if lease_read == 'later' else 0.70
        return httpx.Response(200, headers={} if lease_read == 'later' else headers, json=isolate_payload(api_stub, expires_at=versions[lease_read]))

    def await_renewal_deadline(isolate):
        nonlocal delay
        if isolate._id == first:
            delay += isolate._lease.deadline - clock.perf_counter() + 0.025
            release_worker.set()
            assert isolate._lease.stop.wait(2)
        finish_setup(isolate)

    monkeypatch.setattr(_Lease, '_run', delayed_worker)
    monkeypatch.setattr(isolate_module.MutacompIsolate, '_finish_setup', await_renewal_deadline)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, 'provisioning', expires_at=renewed))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202)
    if lease_read == 'later':
        with pytest.raises(_LeaseStateUnconfirmedError):
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert allocations == [first]
    else:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocations == [first, replacement]


@pytest.mark.parametrize(('new_expiry', 'headers'), [
    ('2026-12-08T12:00:16.250Z', {'Date': 'Tue, 08 Dec 2026 12:00:05 GMT'}), (LIVE_EXPIRY, {}),
])
def test_initial_allocation_keeps_a_usable_lease_after_a_lost_verification_acknowledgement(new_expiry, headers, configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expiry = '2026-12-08T12:00:20.250Z'
    expired_date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    verified = threading.Event()

    def verify(request):
        verified.set()
        raise httpx.ReadError('The renewal acknowledgement was lost.', request=request)

    def inspect(_request):
        if verified.is_set():
            return httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=new_expiry))
        return httpx.Response(200, headers=expired_date, json=isolate_payload(api_stub, expires_at=expiry))

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers=expired_date, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = verify
    assert configured.run('work', state=b'state', infrastructure_retries=1).success
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands']
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('phase', ['inspect', 'verify', 'recover', 'cleanup-after-confirmation'])
@pytest.mark.parametrize(('status', 'expected'), [(401, InvalidTokenError), (403, PermissionDeniedError)])
def test_initial_lease_verification_preserves_authentication_and_permission_errors(phase, status, expected, configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    expired = isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY)
    inspections = []

    def inspect(request):
        inspections.append(request)
        if phase == 'inspect' or (phase == 'recover' and len(inspections) == 2):
            return httpx.Response(status)
        return httpx.Response(200, headers=date, json=expired)

    def renew(request):
        if phase == 'recover':
            raise httpx.ReadError('The renewal acknowledgement was lost.', request=request)
        if phase == 'cleanup-after-confirmation':
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(status)

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers=date, json=expired)
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    if phase == 'cleanup-after-confirmation':
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(status)
        with pytest.raises(IsolateLeaseExpiredError):
            configured.get(b'state')
    else:
        with pytest.raises(expected) as caught:
            configured.run('never submitted', state=b'state', infrastructure_retries=1)
        assert caught.value.status_code == status
    assert len(inspections) == (2 if phase in ('recover', 'cleanup-after-confirmation') else 1)
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('retirement', 'followup', 'retry'), [
    ('host-receipt', None, True), ('own-receipt', None, False), ('forbidden', None, False),
    ('empty-receipt', 'host-failed', True), ('not-sent', 'host-failed', True), ('not-sent', 'destroying', True),
    ('unknown-send', 'destroying', False), ('empty-receipt', 'failed-after-ready', True),
    ('empty-receipt', 'failed-before-ready', False),
    ('dated-receipt', None, True), ('empty-receipt', 'dated-external', True), ('empty-receipt', 'dated-own', False),
])
def test_unverified_initial_lease_checks_cleanup_for_independent_loss(retirement, followup, retry, configured, api_stub):
    configured.settings.retry_attempts = 1
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    delete_date = {'Date': 'Tue, 08 Dec 2026 12:00:23 GMT'}
    allocations, inspections = [], []
    stage = 'provisioning' if followup == 'failed-before-ready' else 'ready'

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id:
            return httpx.Response(202, headers=date, json=isolate_payload(api_stub, stage, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def renew(request):
        if retirement == 'dated-receipt' or followup in ('dated-external', 'dated-own'):
            threading.Event().wait(0.4)
        raise httpx.ReadError('The renewal acknowledgement was lost.', request=request)

    def inspect(request):
        inspections.append(request)
        if len(inspections) == 1:
            return httpx.Response(200, headers=date, json=isolate_payload(api_stub, stage, expires_at=SUBSECOND_EXPIRY))
        if len(inspections) == 2:
            return httpx.Response(503)
        if followup == 'host-failed':
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        if followup == 'destroying':
            return httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
        if followup in ('dated-external', 'dated-own'):
            destroyed = '2026-12-08T12:00:22.850Z' if followup == 'dated-external' else '2026-12-08T12:00:23.010Z'
            return httpx.Response(200, headers=delete_date, json=isolate_payload(api_stub, 'destroyed', destroyed_at=destroyed))
        return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='unclassified_failure'))

    def delete(request):
        if retirement == 'not-sent':
            raise httpx.ConnectTimeout('The cleanup request did not leave the client.', request=request)
        if retirement == 'unknown-send':
            raise httpx.ReadTimeout('The cleanup acknowledgement was unavailable.', request=request)
        if retirement == 'forbidden':
            return httpx.Response(403)
        if retirement == 'empty-receipt':
            return httpx.Response(202)
        if retirement == 'dated-receipt':
            return httpx.Response(202, headers=delete_date, json=isolate_payload(api_stub, 'destroyed', destroyed_at='2026-12-08T12:00:22.850Z'))
        return httpx.Response(202, json=isolate_payload(
            api_stub, 'destroying', error='agent_lease_expired' if retirement == 'host-receipt' else None,
        ))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = delete
    if retry:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
    else:
        with pytest.raises(_LeaseStateUnconfirmedError):
            configured.run('work', state=b'state', infrastructure_retries=1)
    assert allocations == ([first_id, replacement_id] if retry else [first_id])
    assert len(inspections) == (2 if followup is None else 3)
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1
    assert not any(r.url.path == f'{path}/commands' for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('source', [
    'verification', 'retirement', 'recovery-read', 'never-ready', 'provisioning-poll', 'provisioning-recovery', 'provisioning-verified',
])
def test_initial_cleanup_preserves_ready_observed_during_verification(source, configured, api_stub):
    configured.settings.retry_attempts = 1
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    allocations, inspections = [], []
    reason = 'Cleanup of an isolate on the same host failed.'
    worker_running = source.startswith('provisioning-')
    recovered_lease = source in ('recovery-read', 'never-ready', 'provisioning-recovery')

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id:
            expiry = PAST_EXPIRY if worker_running else SUBSECOND_EXPIRY
            return httpx.Response(202, headers={} if worker_running else date, json=isolate_payload(api_stub, 'provisioning', expires_at=expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def inspect(request):
        inspections.append(request)
        if len(inspections) == 1:
            status = 'provisioning' if recovered_lease or source == 'provisioning-verified' else 'ready'
            return httpx.Response(200, headers=date, json=isolate_payload(api_stub, status, expires_at=SUBSECOND_EXPIRY))
        if source in ('verification', 'provisioning-verified'):
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error=reason))
        if recovered_lease:
            status = 'provisioning' if source == 'never-ready' else 'ready'
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, status, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(503)

    def renew(request):
        if source == 'provisioning-verified':
            return httpx.Response(200, headers=date, json=isolate_payload(api_stub))
        raise httpx.ReadError('The renewal acknowledgement was lost.', request=request)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error=reason))
    if source == 'provisioning-verified':
        api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    if source == 'never-ready':
        with pytest.raises(_LeaseStateUnconfirmedError):
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert allocations == [first_id]
    else:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocations == [first_id, replacement_id]
    assert len(inspections) == 2
    assert sum(r.url.path == f'{path}/commands' for r in api_stub.requests) == int(source == 'provisioning-verified')


@pytest.mark.parametrize('worker_started', [False, True])
@pytest.mark.parametrize('refresh_status', ['ready', 'provisioning'])
def test_provisioning_keeps_readiness_from_every_expiry_read(worker_started, refresh_status, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    original, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{original}'
    polling = threading.Event()
    allocations, reads, renewals = [], [], []
    initial_expiry, later_expiry = '2026-12-08T12:00:30.500Z', '2026-12-08T12:00:31.250Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:00:32 GMT'}
    reason = 'Cleanup of another sandbox failed.'

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else original
        allocations.append(api_stub.isolate_id)
        if len(allocations) == 1:
            headers = {'Date': SERVER_DATE} if worker_started else late
            return httpx.Response(202, headers=headers, json=isolate_payload(api_stub, 'provisioning', expires_at=initial_expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def inspect(_request):
        reads.append(True)
        if len(reads) == 1:
            if worker_started:
                polling.set()
                assert tracked_leases[0].stop.wait(2)
            return httpx.Response(200, headers=late, json=isolate_payload(api_stub, 'provisioning', expires_at=initial_expiry))
        if len(reads) == 2:
            return httpx.Response(200, headers=late, json=isolate_payload(api_stub, refresh_status, expires_at=later_expiry))
        return httpx.Response(200, headers=late, json=isolate_payload(api_stub, 'failed', expires_at=later_expiry, error=reason))

    def renew(request):
        renewals.append(True)
        if worker_started and len(renewals) == 1:
            assert polling.wait(2)
            raise httpx.ReadTimeout('The renewal acknowledgement was lost.', request=request)
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error=reason))
    if refresh_status == 'ready':
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocations == [original, replacement]
        commands = [f'/v1/isolates/{replacement}/commands']
    else:
        expected = ServerUnavailableError if worker_started else _LeaseStateUnconfirmedError
        with pytest.raises(expected):
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert allocations == [original]
        commands = []
    assert len(renewals) == 1 + int(worker_started)
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == commands


@pytest.mark.parametrize(('check_status', 'later_read', 'cancel'), [
    ('ready', 503, False), ('ready', 200, False), ('ready', 503, True),
    ('provisioning', 503, False), ('provisioning', 200, False), ('failed', 503, False),
])
def test_verified_allocation_handoff_uses_the_latest_addressed_state(check_status, later_read, cancel, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    probe_date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    expired_receipt = '2026-12-08T12:00:19.800Z'
    checks = []
    token = SimpleToken()

    def read_isolate(_request):
        checks.append(True)
        if len(checks) == 1:
            return httpx.Response(200, headers=probe_date, json=isolate_payload(
                api_stub, 'provisioning', expires_at=SUBSECOND_EXPIRY,
            ))
        if check_status == 'failed' and len(checks) == 2:
            return httpx.Response(200, headers=probe_date, json=isolate_payload(
                api_stub, 'failed', expires_at=SUBSECOND_EXPIRY, error='Native isolate creation failed.',
            ))
        if later_read == 503:
            return httpx.Response(503)
        return httpx.Response(200, headers=probe_date, json=isolate_payload(api_stub))

    def renew(_request):
        if cancel:
            token.cancel()
        if check_status == 'failed':
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, headers=probe_date, json=isolate_payload(api_stub, check_status, expires_at=LIVE_EXPIRY))

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, json=isolate_payload(api_stub, 'provisioning', expires_at=expired_receipt),
    )
    api_stub.routes['GET', path] = read_isolate
    api_stub.routes['POST', f'{path}/renew'] = renew
    if cancel:
        with pytest.raises(OperationCancelledError):
            configured.get(b'state', token=token)
        assert any(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests)
        assert all(not r.url.path.endswith('/commands') for r in api_stub.requests)
    elif check_status == 'failed':
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
    elif check_status == 'provisioning' and later_read == 503:
        with pytest.raises(ServerUnavailableError):
            configured.run('work', state=b'state', infrastructure_retries=1)
    else:
        assert configured.run('work', state=b'state', token=token, infrastructure_retries=1).success
        assert [request.url.path for request in api_stub.requests if request.url.path.endswith('/commands')] == [f'{path}/commands']
    if check_status != 'provisioning':
        assert len(checks) == (2 if check_status == 'failed' else 1)
    assert sum(request.url.path == '/v1/isolates' for request in api_stub.requests) == 1


@pytest.mark.parametrize(('renewal_status', 'first_read', 'expected'), [
    ('ready', 'before-poll', None), ('ready', 'delayed', None), ('ready', 503, None),
    ('ready', 403, PermissionDeniedError), ('ready', 404, APIError), ('ready', 'failed', IsolateLostError),
    ('provisioning', 'delayed', ServerUnavailableError), ('provisioning', 503, ServerUnavailableError),
])
def test_provisioning_handoff_keeps_ready_confirmed_by_background_renew(renewal_status, first_read, expected, configured, api_stub, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    poll_started, renewal_processed = threading.Event(), threading.Event()
    scheduled = _Lease._schedule_renewal
    poll_provisioning = _Lease.poll_provisioning
    reads = []
    advanced_expiry = '2099-01-02T00:00:00Z'

    def remember_renewal(lease, reply, payload):
        scheduled(lease, reply, payload)
        if payload.get('expires_at') == advanced_expiry:
            renewal_processed.set()

    def inspect(_request):
        reads.append(True)
        if len(reads) != 1:
            return httpx.Response(503)
        # The read transaction returned provisioning before the renewal saw ready.
        stale = isolate_payload(api_stub, 'provisioning', expires_at=LIVE_EXPIRY)
        poll_started.set()
        assert renewal_processed.wait(2)
        if first_read == 'failed':
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='Cleanup of another sandbox failed.'))
        return httpx.Response(200, json=stale) if first_read == 'delayed' else httpx.Response(first_read)

    def poll_after_renewal(lease):
        poll_started.set()
        assert renewal_processed.wait(2)
        return poll_provisioning(lease)

    def renew(_request):
        assert poll_started.wait(2)
        return httpx.Response(200, json=isolate_payload(api_stub, renewal_status, expires_at=advanced_expiry))

    monkeypatch.setattr(_Lease, '_schedule_renewal', remember_renewal)
    if first_read == 'before-poll':
        monkeypatch.setattr(_Lease, 'poll_provisioning', poll_after_renewal)
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'provisioning'))
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew

    if expected is None:
        assert configured.run('work', state=b'state', infrastructure_retries=0).success
        assert any(r.url.path == f'{path}/commands' for r in api_stub.requests)
        assert len(reads) == int(first_read != 'before-poll')
    else:
        with pytest.raises(expected) as caught:
            configured.run('work', state=b'state', infrastructure_retries=0)
        assert type(caught.value) is expected
        assert not any(r.url.path == f'{path}/commands' for r in api_stub.requests)
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize(('renewal', 'poll_status', 'expected'), [
    ('ready', 503, None),
    ('provisioning', 503, ServerUnavailableError),
    ('ready', 403, PermissionDeniedError),
])
def test_inflight_renewal_can_confirm_ready_after_an_unavailable_poll(configured, api_stub, tracked_leases, renewal, poll_status, expected):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling, renewal_started, release_renewal = threading.Event(), threading.Event(), threading.Event()
    released = []
    reads = []

    def inspect(_request):
        reads.append(True)
        if len(reads) > 1:
            return httpx.Response(poll_status)
        polling.set()
        assert renewal_started.wait(2)
        assert not tracked_leases[0]._renewal_done.is_set()
        timer = threading.Timer(.1, release_renewal.set)
        released.append(timer)
        timer.start()
        return httpx.Response(poll_status)

    def renew(_request):
        assert polling.wait(2)
        renewal_started.set()
        assert release_renewal.wait(2)
        return httpx.Response(200, json=isolate_payload(api_stub, renewal, expires_at='2099-01-02T00:00:00Z'))

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, json=isolate_payload(api_stub, 'provisioning'),
    )
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    try:
        if expected is None:
            assert configured.run('work', state=b'state', infrastructure_retries=0).success
            assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands']
        else:
            with pytest.raises(expected) as caught:
                configured.run('work', state=b'state', infrastructure_retries=0)
            assert type(caught.value) is expected
            assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    finally:
        release_renewal.set()
        for timer in released:
            timer.join()
    assert len(tracked_leases) == 1


@pytest.mark.parametrize('receipt', ['initial-ready', 'renewed', 'recovered', 'late-renewal', 'observed-extension', 'first-clock'])
def test_the_worker_schedules_from_the_current_usable_lease(receipt, configured, api_stub, monkeypatch):  # noqa: PLR0915
    # Start a fresh virtual server clock at the first addressed read.
    server_base = datetime.now(timezone.utc).replace(microsecond=0)
    if receipt == 'first-clock':
        server_base -= timedelta(seconds=20)
    clocks_start = perf_counter()
    offset = 0.0
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + offset, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    configured.settings.renew_interval = 60
    configured.settings.retry_attempts = 1
    configured.settings.request_timeout = 30
    path = f'/v1/isolates/{api_stub.isolate_id}'
    renewals = []
    worker_renewed = threading.Event()
    initially_ready = receipt == 'initial-ready'
    ready_on_first_read = initially_ready or receipt in ('observed-extension', 'first-clock')
    known_expiry = server_base + timedelta(seconds=10) if ready_on_first_read else server_base - timedelta(milliseconds=200)

    def server_now():
        return server_base + timedelta(seconds=clock.perf_counter() - clocks_start)

    def headers():
        return {'Date': format_datetime(server_now(), usegmt=True)}

    def allocate(_request):
        if initially_ready:
            return httpx.Response(202, headers=headers(), json=isolate_payload(api_stub, expires_at=known_expiry.isoformat()))
        stale_expiry = known_expiry if receipt == 'first-clock' else server_base - timedelta(seconds=1)
        return httpx.Response(202, json=isolate_payload(api_stub, 'provisioning', expires_at=stale_expiry.isoformat()))

    def inspect(_request):
        status = 'ready' if ready_on_first_read or renewals else 'provisioning'
        return httpx.Response(200, headers=headers(), json=isolate_payload(api_stub, status, expires_at=known_expiry.isoformat()))

    def renew(request):
        nonlocal known_expiry, offset
        first_verified_write = not ready_on_first_read and not renewals
        if not first_verified_write and known_expiry <= server_now():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        known_expiry = server_now() + timedelta(seconds=10)
        renewals.append(known_expiry)
        if first_verified_write and receipt == 'recovered':
            raise httpx.ReadTimeout('The renewal acknowledgement was lost.', request=request)
        if first_verified_write and receipt == 'late-renewal':
            offset = 11.0
        if not first_verified_write:
            worker_renewed.set()
        return httpx.Response(200, headers=headers(), json=isolate_payload(api_stub, expires_at=known_expiry.isoformat()))

    def command(_request):
        if known_expiry <= server_now():
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued',
            'queued_deadline': (server_now() + timedelta(seconds=10)).isoformat(),
        })

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/commands'] = command
    if receipt == 'late-renewal':
        with pytest.raises(IsolateLeaseExpiredError):
            configured.get(b'state')
        assert len(renewals) == 1
        assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    else:
        with configured.scope(state=b'state') as isolate:
            offset = 5.0  # Long enough for the worker to renew a current ten-second lease.
            assert worker_renewed.wait(2)
            offset = 11.0  # After the original expiry, before the renewed expiry.
            assert isolate.run('work').success
            assert len(renewals) >= (1 if ready_on_first_read else 2)


@pytest.mark.parametrize('delayed_version', ['older', 'first-clock', 'first-clock-older', 'newer'])
def test_overlapping_renewal_receipts_keep_the_later_lease_version(delayed_version, configured, api_stub):
    configured.settings.renew_interval = 60
    current = '2026-12-08T12:00:30.500Z'
    delayed = {'first-clock': current, 'newer': '2026-12-08T12:00:31.500Z'}.get(delayed_version, '2026-12-08T12:00:29.500Z')
    with configured.scope(state=b'state') as isolate:
        now = perf_counter()
        headers = {'date': SERVER_DATE}
        current_reply = Reply(b'', {} if delayed_version.startswith('first-clock') else headers, now + .10, now + .20, now + .20, now + .10)
        delayed_reply = Reply(b'', headers, now, now + .30, now + .30, now)
        isolate._lease._schedule_renewal(current_reply, isolate_payload(api_stub, expires_at=current))
        isolate._lease._schedule_renewal(delayed_reply, isolate_payload(api_stub, expires_at=delayed))
        expected = delayed if delayed_version == 'newer' else current
        accepted = delayed_reply if delayed_version == 'newer' else current_reply
        assert isolate._lease.expires_at == datetime.fromisoformat(expected.replace('Z', '+00:00'))
        assert isolate._lease.server_clock is not None
        assert isolate._lease.ready_reply is accepted
        assert isolate._lease._lease_received_at == accepted.headers_at
        scheduled_at = isolate._lease.renew_at
        payload = isolate_payload(api_stub, expires_at=expected)
        read = Reply(json.dumps(payload).encode(), headers, now + .40, now + .50, now + .50, now + .40)
        isolate._lease.observe_state(api_module.isolate_observation(read, payload))
        assert isolate._lease.renew_at == scheduled_at


@pytest.mark.parametrize(('initial_clock', 'poll_interval', 'lease_end'), [
    (True, 12, 10), (False, 12, 18), (False, 8.5, 10),
])
def test_first_dated_observation_wakes_lease_worker(configured, api_stub, monkeypatch, initial_clock, poll_interval, lease_end):  # noqa: PLR0913, PLR0915
    scale = 5 if poll_interval == 8.5 else 20
    origin = perf_counter()
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=30)
    clock = SimpleNamespace(perf_counter=lambda: origin + (perf_counter() - origin) * scale, sleep=lambda delay: sleep(delay / scale))
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    configured.settings.renew_interval = 60
    configured.settings.poll_interval = poll_interval
    configured.settings.operation_timeout = 40
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    initial_expiry = base + timedelta(seconds=10)
    expiry = base + timedelta(seconds=lease_end)
    waits, renewal_times, lease_expiries = [], [], []
    second_wait = threading.Event()
    renewed = threading.Event()
    start = _Lease.start

    def scale_worker_waits(lease):
        original_wait = lease._schedule_changed.wait

        def scaled_wait(timeout):
            waits.append(timeout)
            if len(waits) == 2:
                second_wait.set()
            return original_wait(timeout / scale)

        lease._schedule_changed.wait = scaled_wait
        start(lease)

    def server_now():
        return base + timedelta(seconds=clock.perf_counter() - origin)

    def headers():
        return {'Date': format_datetime(server_now(), usegmt=True)}

    def ready():
        return isolate_payload(api_stub, 'ready', expires_at=expiry.isoformat())

    def allocate(_request):
        if initial_clock:
            lease_expiries.append(expiry)
            return httpx.Response(202, headers=headers(), json=ready())
        # The original allocation receipt was forwarded without Date.
        return httpx.Response(202, json=isolate_payload(api_stub, 'provisioning', expires_at=initial_expiry.isoformat()))

    def inspect(_request):
        nonlocal expiry
        # The first dated response arrives while the worker is sleeping on its local estimate.
        assert second_wait.wait(.5)
        expiry = server_now() + timedelta(seconds=30)
        lease_expiries.append(expiry)
        return httpx.Response(200, headers=headers(), json=ready())

    def renew(_request):
        nonlocal expiry
        now = server_now()
        if expiry <= now:
            return httpx.Response(409, headers=headers(), json={'detail': 'Isolate is no longer renewable'})
        renewal_times.append(now)
        expiry = now + timedelta(seconds=60)
        renewed.set()
        return httpx.Response(200, headers=headers(), json=ready())

    def submit(_request):
        if expiry <= server_now():
            return httpx.Response(409, headers=headers(), json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, headers=headers(), json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued',
            'queued_deadline': (server_now() + timedelta(seconds=60)).isoformat(),
        })

    monkeypatch.setattr(_Lease, 'start', scale_worker_waits)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/commands'] = submit
    with configured.scope(state=b'state') as isolate:
        if not initial_clock:
            assert waits[1] > poll_interval - 1
        assert renewed.wait(5)
        assert isolate.run('work').success
        assert renewal_times
        assert renewal_times[0] < lease_expiries[-1]


@pytest.mark.parametrize('get_has_date', [True, False])
def test_active_read_can_use_already_known_server_clock_to_keep_newer_lease(configured, api_stub, monkeypatch, get_has_date):  # noqa: PLR0915
    scale = 5
    started = perf_counter()
    server_start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=30)
    virtual = SimpleNamespace(
        perf_counter=lambda: started + (perf_counter() - started) * scale,
        sleep=lambda duration: sleep(duration / scale),
    )
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', virtual)
    settings = configured.settings
    settings.poll_interval = .1
    settings.renew_interval = .04
    settings.request_timeout = 20
    settings.operation_timeout = 20
    settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    first_renewal = threading.Event()
    first_ack = threading.Event()
    renewals = []
    expiry = server_start + timedelta(seconds=10)
    start = _Lease.start

    def start_scaled(lease):
        wait = lease._schedule_changed.wait
        lease._schedule_changed.wait = lambda delay: wait(delay / scale)
        start(lease)

    def elapsed():
        return virtual.perf_counter() - started

    def now():
        return server_start + timedelta(seconds=elapsed())

    def headers():
        return {'Date': format_datetime(now(), usegmt=True)}

    def state(status='ready'):
        return isolate_payload(api_stub, status, expires_at=expiry.isoformat())

    def inspect(_request):
        nonlocal expiry
        assert first_renewal.wait(2)
        if elapsed() < 8:
            virtual.sleep(8 - elapsed())
        # Another client renews before the current lease expires, even if this read was delayed.
        expiry = now() + timedelta(seconds=10)
        return httpx.Response(200, headers=headers() if get_has_date else {}, json=state())

    def renew(_request):
        nonlocal expiry
        if now() >= expiry:
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        expiry = now() + timedelta(seconds=10)
        renewals.append(expiry)
        if len(renewals) == 1:
            response = httpx.Response(200, json=state('provisioning'))
            first_renewal.set()
            assert first_ack.wait(3)
            return response
        return httpx.Response(200, headers=headers(), json=state())

    def command(_request):
        if now() >= expiry:
            return httpx.Response(409, headers=headers(), json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, headers=headers(), json={
            'id': api_stub.command_id,
            'isolate_id': api_stub.isolate_id,
            'status': 'queued',
            'queued_deadline': (now() + timedelta(seconds=10)).isoformat(),
        })

    monkeypatch.setattr(_Lease, 'start', start_scaled)
    api_stub.routes['POST', '/v1/isolates'] = lambda _: httpx.Response(
        202, headers=headers(), json=state('provisioning'),
    )
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/commands'] = command
    api_stub.routes['DELETE', path] = lambda _: httpx.Response(202, headers=headers(), json=state('destroying'))

    with configured.scope(state=b'state') as isolate:
        try:
            assert elapsed() < 10
            virtual.sleep(max(0, 11 - elapsed()))
        finally:
            first_ack.set()
        assert isolate._lease._renewal_done.wait(2)
        # Observe the outcome after the delayed acknowledgement has been processed.
        virtual.sleep(.3)
        assert renewals[0] < now() < expiry
        assert isolate.run('work').success


def test_loss_exception_inherits_both_retry_and_plugin_errors():
    assert issubclass(IsolateLostError, InfrastructureError)
    assert issubclass(IsolateLostError, IsolateUnavailableError)
    assert issubclass(IsolateLeaseExpiredError, IsolateLostError)


@pytest.mark.parametrize('failure_type', [InvalidTokenError, PermissionDeniedError, _LeaseStateUnconfirmedError])
def test_delayed_local_deadline_preserves_the_existing_lease_diagnosis(failure_type, configured, api_stub):
    with configured.scope as isolate:
        failure = failure_type('An earlier observation established this failure.')
        isolate._lease.fail(failure)
        expiry = IsolateLeaseExpiredError('The worker noticed the older local deadline.')
        expiry._evidence = _LossEvidence.LEASE_DEADLINE
        isolate._lease.fail(expiry, from_worker=True)
        with pytest.raises(failure_type) as caught:
            isolate.run('not submitted')
        assert type(caught.value) is type(failure)
        assert caught.value.args == failure.args
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)


@pytest.mark.parametrize(('entrypoint', 'status', 'expected'), [
    *[(entrypoint, status, expected) for entrypoint in ('run', 'snapshot')
      for status, expected in ((401, InvalidTokenError), (403, PermissionDeniedError))],
    ('accepted', 403, PermissionDeniedError), ('confirmed', 403, IsolateLeaseExpiredError),
])
def test_late_lease_read_denial_takes_precedence_over_inferred_expiry(entrypoint, status, expected, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expiry = '2026-12-08T12:00:20.350Z'
    deleting = threading.Event()
    schedule = _Lease._schedule_renewal
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def defer_renewal(lease, reply, payload):
        schedule(lease, reply, payload)
        lease.renew_at = lease.deadline + 1

    def inspect(_request):
        if entrypoint == 'accepted' and not deleting.is_set():
            return httpx.Response(503)
        return httpx.Response(status)

    def delete(_request):
        deleting.set()
        if status == 401:
            return httpx.Response(status)
        return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    def poll(_request):
        timer_paused.clear()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(503)

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', defer_renewal)
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    isolate = configured.get(b'state')
    if entrypoint not in ('accepted', 'confirmed'):
        timer_paused.clear()
    try:
        if entrypoint == 'confirmed':
            tracked_leases[0].fail(IsolateLeaseExpiredError('The server confirmed expiry.'))
        elif entrypoint != 'accepted':
            assert tracked_leases[0].stop.wait(2)
        operation = isolate.read if entrypoint == 'snapshot' else lambda: isolate.run('work')
        with pytest.raises(expected) as caught:
            operation()
        assert type(caught.value) is expected
        if isinstance(caught.value, APIError):
            assert caught.value.status_code == status
    finally:
        if status == 401:
            with pytest.raises(InvalidTokenError):
                isolate.kill()
        else:
            isolate.kill()
    assert sum(r.url.path.endswith(('/commands', '/snapshots')) for r in api_stub.requests) == (1 if entrypoint == 'accepted' else 0)


@pytest.mark.parametrize(('entrypoint', 'timing', 'batch_status', 'detail_status', 'expected'), [
    *[(entrypoint, 'late', batch, detail, expected) for entrypoint in ('run', 'chain') for batch, detail, expected in (
        (404, 403, PermissionDeniedError), (503, 401, InvalidTokenError), (403, 503, PermissionDeniedError),
        (401, 503, InvalidTokenError), (503, 503, IsolateUnavailableError if entrypoint == 'run' else None),
    )],
    *[(entrypoint, timing, batch, detail, expected) for entrypoint in ('run', 'reuse-pool') for timing, batch, detail, expected in (
        ('early', 404, 403, PermissionDeniedError), ('early', 401, 503, InvalidTokenError),
        ('early', 503, 503, IsolateUnavailableError), ('early-recovered', 404, 403, None),
    )],
    *[('chain', timing, 200, detail, expected) for timing in ('early-timeout-prefix', 'late-timeout-prefix')
      for detail, expected in ((401, InvalidTokenError), (403, PermissionDeniedError), (503, None))],
])
def test_original_command_read_denial_stops_inferred_expiry_retries(entrypoint, timing, batch_status, detail_status, expected, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first}'
    expiry = '2026-12-08T12:00:20.350Z'
    retired = threading.Event()
    allocations = []
    schedule, preflight = _Lease._schedule_renewal, isolate_module.MutacompIsolate._check_before_work
    recovers = timing == 'early-recovered'
    timed_out_prefix = timing.endswith('timeout-prefix')

    def in_denial_phase():
        return not retired.is_set() if timing.startswith('early') else retired.is_set()

    def defer_renewal(lease, reply, payload):
        schedule(lease, reply, payload)
        if lease.isolate_id == first:
            lease.deadline = None
            lease.renew_at = float('inf')

    def expire_lease():
        lease = tracked_leases[0]
        if not lease.stop.is_set():
            loss = IsolateLeaseExpiredError('The isolate lease expired without renewal.')
            loss._evidence = _LossEvidence.LEASE_DEADLINE
            lease.fail(loss, from_worker=True)
        assert lease.stop.wait(2)

    def wait_after_prefix(isolate):
        if isolate._id == first and isolate._lease.cleanup.results:
            expire_lease()
        preflight(isolate)

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        version = expiry if api_stub.isolate_id == first else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=version))

    def poll(_request):
        if timed_out_prefix and api_stub.isolate_id == first:
            return result(api_stub, 'timed_out', returncode=None, stdout='saved output')
        if api_stub.isolate_id == replacement or entrypoint == 'chain' or (recovers and retired.is_set()):
            return result(api_stub, stdout='saved output' if api_stub.isolate_id == first else 'replacement output')
        expire_lease()
        denied = expected in (PermissionDeniedError, InvalidTokenError)
        return httpx.Response(404 if in_denial_phase() and (denied or recovers) else 503)

    def delete(_request):
        retired.set()
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    def command_status(_request):
        if timed_out_prefix and in_denial_phase():
            return httpx.Response(200, json=[{
                'id': api_stub.command_id, 'isolate_id': first, 'status': 'timed_out', 'cancel_reason': 'timeout',
            }])
        return httpx.Response(batch_status if in_denial_phase() else 503)

    monkeypatch.setattr(_Lease, '_schedule_renewal', defer_renewal)
    monkeypatch.setattr(isolate_module.MutacompIsolate, '_check_before_work', wait_after_prefix)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(
        api_stub, 'destroying' if retired.is_set() else 'ready', expires_at=expiry,
    ))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = command_status
    api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _request: httpx.Response(detail_status if in_denial_phase() else 503)

    def invoke():
        if entrypoint == 'chain':
            return configured.chain('work', 'next', state=b'state', infrastructure_retries=1)[-1]
        if entrypoint == 'reuse-pool':
            pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
            try:
                future = pool.run('work')
            finally:
                pool.kill()
            if future.exception is not None:
                raise future.exception
            return future.results[0]
        return configured.run('work', state=b'state', infrastructure_retries=1)

    if expected is None:
        assert invoke().stdout == ('saved output' if recovers else 'replacement output')
        assert allocations == ([first] if recovers else [first, replacement])
    else:
        with pytest.raises(expected) as caught:
            invoke()
        assert type(caught.value) is expected
        assert [step.stdout for step in caught.value.results] == (['saved output'] if entrypoint == 'chain' else [])
        assert allocations == [first]
    assert sum(r.url.path == f'{path}/commands' for r in api_stub.requests) == 1


@pytest.mark.parametrize('entrypoint', ['run', 'reuse-pool'])
@pytest.mark.parametrize('lookup', ['denied', 'unavailable', 'denied-then-result'])
def test_confirmed_expiry_keeps_denial_of_original_command_outcome(entrypoint, lookup, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    original, replacement = api_stub.isolate_id, str(uuid4())
    first, second = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{original}'
    expiry = '2026-12-08T12:00:30.500Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    polling, deleted = threading.Event(), threading.Event()
    allocations, submissions, detail_reads = [], [], []

    def allocate(request):
        if allocations and lookup == 'denied':
            assert request.headers['Authorization'] == 'Bearer renewed-valid-token'
        api_stub.isolate_id = replacement if allocations else original
        allocations.append(api_stub.isolate_id)
        expires_at = expiry if len(allocations) == 1 else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expires_at))

    def submit(_request):
        submissions.append(api_stub.isolate_id)
        identifier = first if api_stub.isolate_id == original else second
        return httpx.Response(202, json={
            'id': identifier, 'isolate_id': api_stub.isolate_id, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def renew(_request):
        if polling.is_set():
            return httpx.Response(409, headers=late, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        if command_id == second:
            return result(SimpleNamespace(command_id=second), stdout='replacement command')
        assert command_id == first
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        if lookup == 'denied-then-result' and deleted.is_set():
            return result(api_stub, stdout='completed original command')
        return httpx.Response(503)

    def inspect(_request):
        status = 'destroying' if deleted.is_set() else 'ready'
        return httpx.Response(200, headers=late, json=isolate_payload(api_stub, status, expires_at=expiry))

    def delete(_request):
        deleted.set()
        if lookup == 'denied':
            monkeypatch.setenv('MUTACOMP_TOKEN', 'renewed-valid-token')
        return inspect(_request)

    def detail(_request):
        original_loss = tracked_leases[0].loss
        assert original_loss is not None
        assert original_loss._evidence == _LossEvidence.CONFIRMED_LEASE_EXPIRY
        status = 503
        if lookup == 'denied-then-result':
            status = 403
        elif lookup == 'denied' and deleted.is_set():
            status = 401
        detail_reads.append(status)
        return httpx.Response(status)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{replacement}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', f'/v1/commands/{first}'] = detail

    def invoke():
        if entrypoint == 'reuse-pool':
            pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
            try:
                future = pool.run('work')
            finally:
                pool.kill()
            if future.exception is not None:
                raise future.exception
            return future.results[0]
        return configured.run('work', state=b'state', infrastructure_retries=1)

    if lookup == 'denied':
        with pytest.raises(InvalidTokenError):
            invoke()
        assert allocations == [original]
        assert submissions == [original]
        assert 401 in detail_reads
    elif lookup == 'denied-then-result':
        assert invoke().stdout == 'completed original command'
        assert allocations == [original]
        assert submissions == [original]
        assert 403 in detail_reads
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            invoke()
        assert type(caught.value) is IsolateUnavailableError
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
        assert allocations == submissions == [original]
    assert detail_reads


@pytest.mark.parametrize('entrypoint', [
    'run', 'benchmarks', 'snapshot', 'snapshot-rejected', 'snapshot-failed', 'snapshot-failed-earlier', 'snapshot-failed-undated',
])
@pytest.mark.parametrize(('retirement', 'expected'), [('live', _LeaseStateUnconfirmedError), ('host-loss', IsolateLostError), ('same', IsolateLeaseExpiredError)])
def test_inferred_expiry_checks_the_retired_lease_before_leaving_work(entrypoint, retirement, expected, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    operation = {'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot'}
    schedule = _Lease._schedule_renewal
    expiry = '2026-12-08T12:00:20.350Z'
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def defer_renewal(lease, reply, payload):
        schedule(lease, reply, payload)
        lease.renew_at = lease.deadline + 1

    def reject(_request):
        timer_paused.clear()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(409, json={'detail': 'Agent is not accepting work'})

    def fail_snapshot(_request):
        timer_paused.clear()
        assert tracked_leases[0].stop.wait(2)
        finished_at = {
            'snapshot-failed-earlier': '2026-12-08T12:00:20.100Z', 'snapshot-failed': '2026-12-08T12:00:20.390Z',
        }.get(entrypoint)
        return httpx.Response(200, json={**operation, 'status': 'failed', 'error': 'snapshot_failed', 'finished_at': finished_at})

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', defer_renewal)
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
        api_stub, expires_at=expiry,
    ))
    api_stub.routes['GET', path] = lambda _request: httpx.Response(503)
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
        api_stub, 'destroying', expires_at='2026-12-08T12:00:35Z' if retirement == 'live' else expiry,
        error='agent_lease_expired' if retirement == 'host-loss' else None,
    ))
    if entrypoint == 'snapshot-rejected':
        api_stub.routes['POST', f'{path}/snapshots'] = reject
    elif entrypoint.startswith('snapshot-failed'):
        api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(202, json={**operation, 'status': 'pending'})
        api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = fail_snapshot
    with configured.scope(state=b'state') as isolate:
        if entrypoint in ('run', 'snapshot', 'benchmarks'):
            timer_paused.clear()
            assert tracked_leases[0].stop.wait(2)
        if entrypoint in ('snapshot-failed', 'snapshot-failed-earlier'):
            expected = IsolateUnavailableError
        invoke = {'run': lambda: isolate.run('never sent'), 'benchmarks': isolate.get_benchmarks}.get(entrypoint, isolate.read)
        with pytest.raises(expected) as caught:
            invoke()
        assert type(caught.value) is expected
    assert not any(r.url.path.endswith(('/commands', '/benchmark-results')) for r in api_stub.requests)
    assert sum(r.url.path.endswith('/snapshots') for r in api_stub.requests) == int(entrypoint.startswith('snapshot-'))
    assert sum(r.url.path.startswith('/v1/operations/') for r in api_stub.requests) == int(entrypoint.startswith('snapshot-failed'))


@pytest.mark.parametrize('ready_seen_by', ['poll', 'renew', 'renew-before-failed-poll', None])
def test_provisioning_remembers_ready_evidence_from_both_requests(ready_seen_by, configured, api_stub, tracked_leases, monkeypatch):
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    isolate_ids = iter((first_id, replacement_id))
    poll_started = threading.Event()
    renewed_ready = threading.Event()
    saw_ready = threading.Event()
    original_mark_ready = _Lease.mark_ready

    def mark_ready(lease):
        original_mark_ready(lease)
        if lease.isolate_id == first_id:
            saw_ready.set()

    def allocate(_request):
        api_stub.isolate_id = next(isolate_ids)
        return httpx.Response(202, json=isolate_payload(api_stub, 'provisioning' if api_stub.isolate_id == first_id else 'ready'))

    def inspect(_request):
        if threading.current_thread() is tracked_leases[0].thread or poll_started.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='unrecognized_reason'))
        poll_started.set()
        if ready_seen_by == 'renew-before-failed-poll':
            assert saw_ready.wait(2)
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='unrecognized_reason'))
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(200, json=isolate_payload(api_stub, 'ready' if ready_seen_by == 'poll' else 'provisioning'))

    def renew(_request):
        if not poll_started.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub, 'provisioning'))
        if ready_seen_by in ('renew', 'renew-before-failed-poll') and not renewed_ready.is_set():
            renewed_ready.set()
            return httpx.Response(200, json=isolate_payload(api_stub))
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    monkeypatch.setattr(_Lease, 'mark_ready', mark_ready)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    if ready_seen_by is None:
        with pytest.raises(APIError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert caught.value.status_code == 409
        assert len(tracked_leases) == 1
    else:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert [lease.isolate_id for lease in tracked_leases] == [first_id, replacement_id]
        assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'/v1/isolates/{replacement_id}/commands']


def test_failed_provisioning_waits_for_already_inflight_ready_renewal(configured, api_stub):
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    ids = iter((first_id, replacement_id))
    renew_ready = threading.Event()
    return_failure = threading.Event()
    release_renewal = threading.Event()

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        return httpx.Response(202, json=isolate_payload(api_stub, 'provisioning' if api_stub.isolate_id == first_id else 'ready'))

    def renew(_request):
        ready = isolate_payload(api_stub)
        renew_ready.set()
        assert release_renewal.wait(2)
        return httpx.Response(200, json=ready)

    def inspect(_request):
        assert renew_ready.wait(2)
        return_failure.set()
        return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='unrecognized_host_error'))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    with ThreadPoolExecutor(max_workers=1) as pool:
        work = pool.submit(configured.run, 'work', state=b'state', infrastructure_retries=1)
        try:
            assert return_failure.wait(2)
            with pytest.raises(FutureTimeoutError):
                work.result(timeout=0.1)
        finally:
            release_renewal.set()
        assert work.result(timeout=2).success
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'/v1/isolates/{replacement_id}/commands']


@pytest.mark.parametrize('action', ['renew', 'commands', 'snapshots'])
@pytest.mark.parametrize(('state', 'date', 'expected'), [
    ({'status': 'failed', 'error': 'agent_restarted'}, SERVER_DATE, IsolateLostError),
    ({'expires_at': PAST_EXPIRY}, SERVER_DATE, IsolateLeaseExpiredError),
    ({'expires_at': SUBSECOND_EXPIRY}, SERVER_DATE, IsolateLeaseExpiredError),
    ({'expires_at': SUBSECOND_EXPIRY}, None, IsolateLeaseExpiredError),
    ({'expires_at': '2026-12-08T12:00:21.500Z'}, SERVER_DATE, IsolateLeaseExpiredError),
    ({}, SERVER_DATE, APIError),
    ({'status': 'failed', 'error': 'unrecognized_reason'}, SERVER_DATE, IsolateLostError),
])
def test_isolate_state_conflict_is_confirmed_by_reading_the_same_isolate(action, state, date, expected, configured, api_stub):  # noqa: PLR0913
    configured.settings.renew_interval = 0.02 if action == 'renew' else 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    detail = 'Isolate is no longer renewable' if action == 'renew' else 'Isolate is not ready'
    headers = {} if date is None else {'Date': date}
    renewal_allowed = threading.Event()

    def renew_conflict(_request):
        assert renewal_allowed.wait(2)
        return httpx.Response(409, headers=headers, json={'detail': detail})

    if expected is IsolateLeaseExpiredError:
        # The Date also proves expiry of a server-side renewal the client did not observe.
        initial_expiry = '1999-12-31T23:59:40Z' if state['expires_at'] == PAST_EXPIRY else state['expires_at']
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
            202, headers={'Date': 'Fri, 31 Dec 1999 23:59:00 GMT'}, json=isolate_payload(api_stub, expires_at=initial_expiry),
        )
    if action == 'renew' and state.get('expires_at') != PAST_EXPIRY:
        api_stub.routes['POST', f'{path}/renew'] = renew_conflict
    with configured.scope as isolate:
        api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, **state))
        if action == 'renew' and state.get('expires_at') != PAST_EXPIRY:
            api_stub.routes['POST', f'{path}/renew'] = renew_conflict
        else:
            api_stub.routes['POST', f'{path}/{action}'] = lambda _request: httpx.Response(409, headers=headers, json={'detail': detail})
        if state.get('expires_at') == PAST_EXPIRY:
            api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        if action == 'renew':
            if state.get('expires_at') != PAST_EXPIRY:
                renewal_allowed.set()
            assert isolate._lease.stop.wait(2)
        operation = (lambda: isolate.run('work')) if action == 'commands' else isolate.read
        with pytest.raises(expected) as caught:
            operation()
        assert type(caught.value) is expected
        if state.get('expires_at') == PAST_EXPIRY:
            probes = 3 if action == 'renew' else 2
        else:
            probes = 2 if (action == 'renew' and expected is IsolateLeaseExpiredError) or (action != 'snapshots' and expected is APIError) else 1
        assert sum(r.method == 'GET' and r.url.path == path for r in api_stub.requests) == probes
        assert not any(r.url.path == '/v1/commands/results' for r in api_stub.requests)


@pytest.mark.parametrize(('status', 'body'), [
    (409, b'{"detail":"Pending command quota exceeded"}'),
    (409, b'{"detail":"Idempotency key was used with a different request"}'),
    (409, b'not json'),
    (409, b'[]'),
    (404, b'{"detail":"Resource not found"}'),
    (410, b'{"detail":"Isolate is not ready"}'),
    (503, b'{"detail":"Isolate is not ready"}'),
])
def test_ambiguous_submission_errors_do_not_trigger_a_probe_or_a_new_attempt(status, body, configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(status, content=body)
    with pytest.raises(APIError) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert caught.value.status_code == status
    assert caught.value.idempotency_key
    assert not any(r.method == 'GET' and r.url.path == path for r in api_stub.requests)
    assert sum(r.method == 'POST' and r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('probe', ['wrong-isolate', 'not-authorized', 'no-expiry'])
def test_conflict_stays_an_api_error_without_valid_evidence_for_the_requested_isolate(probe, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    if probe == 'wrong-isolate':
        response = httpx.Response(200, json=isolate_payload(api_stub, 'destroyed', id=str(uuid4())))
    elif probe == 'not-authorized':
        response = httpx.Response(404, json={'detail': 'Resource not found'})
    else:
        response = httpx.Response(200, json=isolate_payload(api_stub, expires_at=None))
    api_stub.routes['GET', path] = lambda _request: response
    with pytest.raises(APIError) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert caught.value.status_code == 409
    assert isinstance(caught.value.__cause__, APIError if probe == 'not-authorized' else ProtocolError)


@pytest.mark.parametrize(('initial_expiry', 'observed_expiry', 'headers'), [
    (LIVE_EXPIRY, SUBSECOND_EXPIRY, {}), (SUBSECOND_EXPIRY, LIVE_EXPIRY, {}),
    (LIVE_EXPIRY, SUBSECOND_EXPIRY, {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}),
])
def test_different_lease_version_requires_its_own_evidence(initial_expiry, observed_expiry, headers, configured, api_stub):
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    ids = iter((first_id, next_id))

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        expiry = initial_expiry if api_stub.isolate_id == first_id else LIVE_EXPIRY
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=observed_expiry))
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    if headers:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert api_stub.isolate_id == next_id
        assert sum(r.url.path == f'{path}/renew' for r in api_stub.requests) == 1
    else:
        with pytest.raises(APIError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is APIError
        assert caught.value.status_code == 409
        assert api_stub.isolate_id == first_id


@pytest.mark.parametrize('path_name', ['run', 'chain', 'prepare', 'packages', 'pool', 'pool-reuse'])
@pytest.mark.parametrize('cleanup_status', [404, 503])
def test_rejection_before_command_acceptance_retries_on_a_fresh_isolate(path_name, cleanup_status, configured, api_stub):
    if path_name == 'prepare':
        configured.prepare = ['setup']
    elif path_name == 'packages':
        configured.packages = ['example']

    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    isolate_ids = iter((first_id, replacement_id))

    def allocate(_request):
        api_stub.isolate_id = next(isolate_ids)
        return httpx.Response(202, json=isolate_payload(api_stub))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='sleep'))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(cleanup_status)

    if path_name in ('pool', 'pool-reuse'):
        pool = configured.pool(size=1, reuse=path_name == 'pool-reuse', state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('work')
        finally:
            pool.kill()
        assert future.exception is None
        results = future.results
    elif path_name == 'chain':
        results = configured.chain('work', 'next', state=b'state', infrastructure_retries=1)
    else:
        results = [configured.run('work', state=b'state', infrastructure_retries=1)]

    assert len(results) == (2 if path_name == 'chain' else 1)
    assert all(output.success for output in results)
    submissions = [r for r in api_stub.requests if r.url.path.endswith('/commands')]
    assert submissions[0].url.path == f'{path}/commands'
    assert all(r.url.path == f'/v1/isolates/{replacement_id}/commands' for r in submissions[1:])
    assert submissions[0].headers['Idempotency-Key'] != submissions[1].headers['Idempotency-Key']


@pytest.mark.parametrize(('entrypoint', 'delete_status'), [
    *[(entrypoint, status) for entrypoint in (
        'run', 'prepare', 'packages', 'pool', 'reuse-pool', 'reuse-pool-prepare', 'chain-prefix', 'setup-prefix', 'uncertain-submit',
    ) for status in (202, 504, 'receipt')],
    ('run', 'second-probe'), ('prepare', 'second-probe'),
])
def test_late_cleanup_proof_retries_only_an_unaccepted_sequence_without_a_prefix(entrypoint, delete_status, configured, api_stub):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    if entrypoint in ('prepare', 'reuse-pool-prepare'):
        configured.prepare = ['setup']
    if entrypoint in ('packages', 'setup-prefix'):
        configured.packages = ['setup']
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    deleting = threading.Event()
    allocations = []
    submissions = []
    accepted = {}
    probes_after_delete = []

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append((api_stub.isolate_id, command))
        runs_prefix = (entrypoint == 'chain-prefix' and command == 'first') or (entrypoint == 'setup-prefix' and command.endswith(' setup'))
        if api_stub.isolate_id == first_id and not runs_prefix:
            if entrypoint == 'uncertain-submit':
                return httpx.Response(503)
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        command_id = str(uuid4())
        accepted[command_id] = command
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        return result(SimpleNamespace(command_id=command_id), stdout=accepted[command_id])

    def delete(_request):
        deleting.set()
        if delete_status == 'receipt':
            return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired'))
        return httpx.Response(202 if delete_status == 'second-probe' else delete_status)

    def inspect(_request):
        if deleting.is_set() and delete_status != 'receipt':
            probes_after_delete.append(True)
            if delete_status == 'second-probe' and len(probes_after_delete) == 1:
                return httpx.Response(503)
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(503)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{replacement_id}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    if entrypoint in ('chain-prefix', 'setup-prefix', 'uncertain-submit'):
        def invoke():
            if entrypoint == 'chain-prefix':
                configured.chain('first', 'work', state=b'state', infrastructure_retries=1)
            else:
                configured.run('work', state=b'state', infrastructure_retries=1)

        with pytest.raises(APIError) as caught:
            invoke()
        assert allocations == [first_id]
        assert [step.stdout for step in caught.value.results] == list(accepted.values())
        assert caught.value.status_code == (503 if entrypoint == 'uncertain-submit' else 409)
    else:
        if entrypoint in ('pool', 'reuse-pool', 'reuse-pool-prepare'):
            pool = configured.pool(size=1, reuse=entrypoint.startswith('reuse-pool'), state=b'state', infrastructure_retries=1)
            try:
                future = pool.run('work')
            finally:
                pool.kill()
            assert future.exception is None
            output, = future.results
        else:
            output = configured.run('work', state=b'state', infrastructure_retries=1)
        assert output.stdout == 'work'
        assert allocations == [first_id, replacement_id]
        assert submissions[0][0] == first_id
        assert all(isolate_id == replacement_id for isolate_id, _command in submissions[1:])
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('entrypoint', 'other_failure'), [
    ('run', APIError), ('chain', APIError),
    *[(phase, error) for phase in ('packages', 'prepare') for error in (APIError, IsolateLostError, IsolateLeaseExpiredError)],
])
def test_failure_from_another_isolate_cannot_retry_a_caller_exception(entrypoint, other_failure, configured, api_stub):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    old_id, new_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{old_id}'
    allocated = []
    submitted = []
    deleting = threading.Event()
    installed = threading.Event()
    finishing_old_scope = threading.Event()

    def allocate(_request):
        api_stub.isolate_id = new_id if allocated else old_id
        allocated.append(api_stub.isolate_id)
        expiry = SUBSECOND_EXPIRY if api_stub.isolate_id == old_id and other_failure is IsolateLeaseExpiredError else LIVE_EXPIRY
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))

    def submit(request):
        submitted.append((api_stub.isolate_id, json.loads(request.content)['command']))
        if api_stub.isolate_id == old_id:
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def delete(_request):
        deleting.set()
        return httpx.Response(504)

    def inspect(_request):
        if other_failure is IsolateLeaseExpiredError:
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        if other_failure is IsolateLostError or (deleting.is_set() and finishing_old_scope.is_set()):
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(503)

    def poll(_request):
        installed.set()
        if entrypoint in ('packages', 'prepare'):
            return result(api_stub)
        return result(api_stub, success=False, returncode=1)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{new_id}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['GET', path] = inspect
    with configured.scope as isolate:
        with pytest.raises(other_failure) as caught:
            isolate.run('rejected old command')
        finishing_old_scope.set()
    # Handle the old exception within its scope, then supply it unchanged to the next call.
    error = caught.value
    assert type(error) is other_failure
    if entrypoint in ('run', 'chain'):
        invoke = configured.run if entrypoint == 'run' else configured.chain
        with pytest.raises(APIError) as failed:
            invoke('already delivered payload', exception=error, state=b'state', infrastructure_retries=1)
        assert failed.value is error
        delivered = 'already delivered payload'
    else:
        configured.packages = ['first', 'second'] if entrypoint == 'packages' else ['first']
        configured.prepare = ['second'] if entrypoint == 'prepare' else None
        caller_thread = threading.current_thread()

        def check():
            if installed.is_set() and threading.current_thread() is caller_thread:
                raise error
            return False

        token = ConditionToken(check, suppress_exceptions=False)
        expected = InterruptedInstallationError if entrypoint == 'packages' else PreparationCommandFailedError
        with pytest.raises(expected) as failed:
            configured.run('work', token=token, state=b'state', infrastructure_retries=1)
        delivered = pip_install('first')
        setup_error = failed.value.__cause__
        if other_failure is APIError:
            assert setup_error is error
        else:
            assert type(setup_error) is MutacompError
            assert setup_error.__cause__ is error
            assert len(setup_error.results) == 1
    assert allocated == [old_id, new_id]
    assert submitted == [(old_id, 'rejected old command'), (new_id, delivered)]


def test_setup_wraps_external_errors_despite_an_active_token_callback(configured, api_stub):
    """An in-flight token poll during setup must not turn an old external failure into unconfirmed work."""
    with configured.scope(state=b'state') as isolate:
        step = result(api_stub)
        error = IsolateLostError('An earlier isolate expired.')
        cleanup = isolate._lease.cleanup
        callback = _CommandUncertainty(callback_unconfirmed=None)
        original_uncertainty = cleanup.uncertainty
        original_setting_up = isolate._setting_up
        original_scope = isolate._scope_reports
        cleanup.uncertainty = _CommandUncertainty(callbacks=frozenset((callback,)))
        isolate._setting_up = True
        isolate._scope_reports = None
        try:
            with pytest.raises(MutacompError) as caught:
                isolate._check_chain_interruption((step,), error)
            assert type(caught.value) is MutacompError
            assert caught.value.results == (step,)
            assert caught.value.__cause__ is error
        finally:
            cleanup.uncertainty = original_uncertainty
            isolate._setting_up = original_setting_up
            isolate._scope_reports = original_scope


def test_direct_isolate_keeps_active_callback_work_as_unconfirmed(configured, api_stub):
    """A raw isolate outside scope setup must still block retry while a token callback is active."""
    isolate = configured.get(b'state')
    try:
        assert isolate._scope_reports is None
        assert not isolate._setting_up
        assert not isolate._defer_scope_retry()
        cleanup = isolate._lease.cleanup
        original_uncertainty = cleanup.uncertainty
        callback = _CommandUncertainty(callback_unconfirmed=None)
        cleanup.uncertainty = _CommandUncertainty(callbacks=frozenset((callback,)))
        error = IsolateLostError('An earlier isolate expired.')
        try:
            with pytest.raises(IsolateUnavailableError) as caught:
                isolate._check_chain_interruption((result(api_stub),), error)
            assert type(caught.value) is IsolateUnavailableError
            assert caught.value.__cause__ is error
        finally:
            cleanup.uncertainty = original_uncertainty
    finally:
        isolate.kill()


def test_a_caller_exception_during_allocation_cannot_be_unwrapped_as_current_setup_loss(configured):
    error = InterruptedInstallationError('Failure in a caller-supplied token.')
    error.__cause__ = IsolateLeaseExpiredError('An earlier isolate expired.')

    def check():
        raise error

    with pytest.raises(InterruptedInstallationError) as caught:
        configured.run('work', token=ConditionToken(check, suppress_exceptions=False), state=b'state', infrastructure_retries=1)
    assert caught.value is error


@pytest.mark.parametrize(('entrypoint', 'policy'), [
    ('run-worker', False), ('chain-callback', False), ('chain-callback', IsolateLeaseExpiredError),
])
def test_another_isolates_expiry_cannot_replay_accepted_work(entrypoint, policy, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocated = []
    polling = threading.Event()
    failed_once = threading.Event()

    def allocate(_request):
        api_stub.isolate_id = next_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        expiry = LIVE_EXPIRY if api_stub.isolate_id == next_id else SUBSECOND_EXPIRY
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))

    def submit_old(request):
        if json.loads(request.content)['command'] == 'old prefix':
            return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit_old
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
    with configured.scope(state=b'state') as isolate, pytest.raises(IsolateLeaseExpiredError) as caught:
        isolate.chain('old prefix', 'old work')
    old_error = caught.value
    assert [step.stdout for step in old_error.results] == ['ok\n']

    def check():
        if polling.is_set():
            owner = tracked_leases[1].thread if entrypoint == 'run-worker' else threading.main_thread()
            if threading.current_thread() is owner and not failed_once.is_set():
                failed_once.set()
                raise old_error
        return False

    def poll(_request):
        polling.set()
        if entrypoint == 'run-worker':
            assert tracked_leases[1].stop.wait(2)
            return httpx.Response(503)
        return result(api_stub, stdout='first output')

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', f'/v1/isolates/{next_id}'] = lambda _request: httpx.Response(503)
    token = ConditionToken(check, suppress_exceptions=False)
    if entrypoint == 'run-worker':
        with pytest.raises(ServerUnavailableError):
            configured.run('once', token=token, state=b'state', infrastructure_retries=1)
        assert tracked_leases[1]._worker_error.__cause__ is old_error
        assert tracked_leases[1].loss is None
    else:
        with pytest.raises(MutacompError) as failed:
            configured.chain('once', 'never submitted', token=token, exception=policy, state=b'state', infrastructure_retries=1)
        assert failed.value.__cause__ is old_error
        assert [step.stdout for step in failed.value.results] == ['first output']
        assert not isinstance(failed.value, InfrastructureError)
    assert allocated == [first_id, next_id]
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['old prefix', 'old work', 'once']


@pytest.mark.parametrize('entrypoint', ['run-after-setup', 'chain-after-setup', 'chain-midstream'])
def test_external_infrastructure_error_does_not_replay_a_completed_prefix(entrypoint, configured, api_stub):
    if entrypoint.endswith('after-setup'):
        configured.prepare = ['first']
    completed = threading.Event()
    error = InfrastructureError('An independent component failed.')

    def poll(_request):
        completed.set()
        return result(api_stub, stdout='saved first step')

    def check():
        if completed.is_set() and threading.current_thread() is threading.main_thread():
            raise error
        return False

    api_stub.routes['POST', '/v1/commands/results'] = poll
    token = ConditionToken(check, suppress_exceptions=False)
    invoke = configured.run if entrypoint == 'run-after-setup' else configured.chain
    commands = ('first', 'never submitted') if entrypoint == 'chain-midstream' else ('never submitted',)
    with pytest.raises(MutacompError) as caught:
        invoke(*commands, token=token, state=b'state', infrastructure_retries=1)
    assert caught.value.__cause__ is error
    assert [step.stdout for step in caught.value.results] == ['saved first step']
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['first']
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('exception', [InfrastructureError, InfrastructureError('Explicit policy')])
def test_chain_preserves_an_explicit_infrastructure_exception_policy(exception, configured, api_stub):
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    allocations = iter((first_id, next_id))
    submissions = []

    def allocate(_request):
        api_stub.isolate_id = next(allocations)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        submissions.append((api_stub.isolate_id, json.loads(request.content)['command']))
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if submissions[-1] == (first_id, 'second'):
            return result(api_stub, success=False, returncode=1)
        return result(api_stub)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    for isolate_id in (first_id, next_id):
        api_stub.routes['POST', f'/v1/isolates/{isolate_id}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    assert all(item.success for item in configured.chain('first', 'second', exception=exception, state=b'state', infrastructure_retries=1))
    assert submissions == [(isolate_id, command) for isolate_id in (first_id, next_id) for command in ('first', 'second')]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('instance', [True, False])
def test_caller_selected_isolate_loss_does_not_replay_a_failed_command(entrypoint, instance, configured, api_stub):
    old_id = api_stub.isolate_id
    expiry = '2026-12-08T12:00:50Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:00:51 GMT'}
    path = f'/v1/isolates/{old_id}'
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=late, json=isolate_payload(api_stub, expires_at=expiry))
    with configured.scope as isolate, pytest.raises(IsolateLeaseExpiredError) as old_failure:
        isolate.run('expired')

    api_stub.isolate_id = str(uuid4())
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, success=False, returncode=1)
    policy = old_failure.value if instance else IsolateLeaseExpiredError
    with pytest.raises(IsolateLeaseExpiredError) as caught:
        getattr(configured, entrypoint)('work', exception=policy, state=b'state', infrastructure_retries=1)
    if instance:
        assert caught.value is policy
    else:
        assert 'return code 1' in str(caught.value)
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['expired', 'work']


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_caller_selected_error_preserves_its_implicit_context(entrypoint, configured, api_stub):
    cause = RuntimeError('The original failure.')
    policy = IsolateLeaseExpiredError('Caller policy.')
    try:
        raise cause
    except RuntimeError:
        try:
            raise policy
        except IsolateLeaseExpiredError:
            pass

    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, success=False, returncode=1)
    with pytest.raises(IsolateLeaseExpiredError) as caught:
        getattr(configured, entrypoint)('work', exception=policy, state=b'state', infrastructure_retries=1)
    assert caught.value is policy
    assert policy.__context__ is cause
    assert not policy.__suppress_context__


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_error_constructor_cannot_replay_a_finished_command_after_losing_another_isolate(entrypoint, configured, api_stub):
    configured.settings.retry_attempts = 1
    diagnostic_id = api_stub.isolate_id
    path = f'/v1/isolates/{diagnostic_id}'
    payload = isolate_payload(api_stub, expires_at='2026-12-08T12:00:50Z')
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=payload)
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:51 GMT'}, json=payload)

    with configured.scope as diagnostic:
        api_stub.isolate_id = str(uuid4())
        del api_stub.routes['POST', '/v1/isolates']
        api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, success=False, returncode=1)

        class CommandError(Exception):
            def __init__(self, message):
                diagnostic.run('fetch diagnostics')
                super().__init__(message)

        with pytest.raises(IsolateLeaseExpiredError):
            getattr(configured, entrypoint)('main command', exception=CommandError, state=b'state', infrastructure_retries=1)
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == [
        'main command', 'fetch diagnostics',
    ]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_failed_cleanup_preserves_the_caller_selected_error_as_context(entrypoint, configured, api_stub):
    cause = RuntimeError('The original failure.')
    policy = IsolateLeaseExpiredError('Caller policy.')
    policy.__cause__ = cause
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, success=False, returncode=1)
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(403)
    with pytest.raises(PermissionDeniedError) as caught:
        getattr(configured, entrypoint)('work', exception=policy, state=b'state', infrastructure_retries=1)
    assert caught.value.__context__ is policy
    assert policy.__cause__ is cause
    assert len(caught.value.results) == 1


@pytest.mark.parametrize('delete_status', [202, 403])
def test_caller_selected_error_is_constructed_before_cleanup(delete_status, configured, api_stub):
    events = []

    class CommandError(IsolateLeaseExpiredError):
        def __init__(self, message):
            events.append('constructed')
            super().__init__(message)

    def delete(_request):
        events.append('deleted')
        return httpx.Response(delete_status)

    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, success=False, returncode=1)
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = delete
    with pytest.raises(CommandError if delete_status == 202 else PermissionDeniedError) as caught:
        configured.run('work', exception=CommandError, state=b'state', infrastructure_retries=1)
    if delete_status == 403:
        assert isinstance(caught.value.__context__, CommandError)
    assert events == ['constructed', 'deleted']


def test_request_failure_precedes_the_caller_selected_command_error(configured, api_stub):
    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/commands'] = lambda _request: httpx.Response(403)
    with pytest.raises(PermissionDeniedError) as caught:
        configured.run('work', exception=IsolateLeaseExpiredError, state=b'state', infrastructure_retries=1)
    assert caught.value.__context__ is None


@pytest.mark.parametrize('callback_error', [InfrastructureError, RuntimeError])
def test_stale_token_failure_keeps_the_lease_available_after_a_completed_command(callback_error, configured, api_stub):
    checking = threading.Event()
    release = threading.Event()
    with configured.scope(state=b'state') as isolate:
        def check():
            if threading.current_thread() is isolate._lease.thread:
                checking.set()
                assert release.wait(2)
                raise callback_error('The callback failed after command completion.')
            return False

        def poll(_request):
            assert checking.wait(2)
            return result(api_stub)

        api_stub.routes['POST', '/v1/commands/results'] = poll
        try:
            assert isolate.run('first', token=ConditionToken(check, suppress_exceptions=False)).success
        finally:
            release.set()
        assert not isolate._lease.stop.wait(0.1)
        assert isolate.run('next task').success


@pytest.mark.parametrize('worker_failed', [False, True])
def test_failed_cleanup_keeps_the_preaccept_context_for_fractional_expiry(worker_failed, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02 if worker_failed else 60
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocated = []
    rejecting = threading.Event()
    deleting = threading.Event()
    probes = []

    def allocate(_request):
        api_stub.isolate_id = next_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        expiry = SUBSECOND_EXPIRY if api_stub.isolate_id == first_id else LIVE_EXPIRY
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))

    def reject(_request):
        if worker_failed:
            rejecting.set()
            assert tracked_leases[0].stop.wait(2)
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    def renew(_request):
        if rejecting.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))

    def inspect(_request):
        probes.append(deleting.is_set())
        if probes[-1]:
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(503)

    def delete(_request):
        deleting.set()
        return httpx.Response(504)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = reject
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    assert configured.run('work', state=b'state', infrastructure_retries=1).success
    assert probes == [False, True]
    assert type(tracked_leases[0].loss) is IsolateLeaseExpiredError
    assert allocated == [first_id, next_id]
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands', f'/v1/isolates/{next_id}/commands']


@pytest.mark.parametrize(('phase', 'delete_status', 'failure'), [
    *[(phase, status, failure) for phase in ('handoff', 'run', 'chain', 'prepare', 'packages') for status in (202, 504)
      for failure in ('unavailable', 'invalid-receipt', 'unconfirmed-lease')],
    ('handoff', 202, 'deferred-probe'),
])
def test_late_cleanup_loss_retries_a_failed_renewal_before_first_submission(phase, delete_status, failure, configured, api_stub, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    if phase in ('packages', 'prepare'):
        setattr(configured, phase, ['setup'])
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocated = []
    failing = threading.Event()
    deleting = threading.Event()
    after_delete = []
    get = configured._get
    finish_setup = isolate_module.MutacompIsolate._finish_setup

    def fail_worker(isolate):
        failing.set()
        assert isolate._lease.stop.wait(2)

    def before_setup(*args, **kwargs):
        isolate = get(*args, **kwargs)
        if isolate._id == first_id and phase in ('handoff', 'prepare', 'packages'):
            fail_worker(isolate)
        return isolate

    def after_setup(isolate):
        finish_setup(isolate)
        if isolate._id == first_id and phase in ('run', 'chain'):
            fail_worker(isolate)

    def allocate(_request):
        api_stub.isolate_id = next_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def renew(_request):
        if not failing.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub))
        if failure == 'invalid-receipt':
            return httpx.Response(200, content=b'invalid lease receipt')
        if failure == 'unconfirmed-lease':
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))
        return httpx.Response(503)

    def inspect(_request):
        if deleting.is_set():
            after_delete.append(True)
            if failure == 'deferred-probe' and len(after_delete) == 1:
                return httpx.Response(503)
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        if failure == 'unconfirmed-lease':
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
        return httpx.Response(503)

    def delete(_request):
        deleting.set()
        return httpx.Response(delete_status)

    monkeypatch.setattr(configured, '_get', before_setup)
    monkeypatch.setattr(isolate_module.MutacompIsolate, '_finish_setup', after_setup)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    if phase == 'chain':
        output, = configured.chain('work', state=b'state', infrastructure_retries=1)
    else:
        output = configured.run('work', state=b'state', infrastructure_retries=1)
    assert output.success
    assert allocated == [first_id, next_id]
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'/v1/isolates/{next_id}/commands'] * (2 if phase in ('packages', 'prepare') else 1)


@pytest.mark.parametrize('receipt', [
    'loss', 'external-destruction', 'recent-clock-only', 'invalid-timestamp', 'conflicting-clocks', 'regressed-clock',
    'wrong-isolate', 'wrong-state', 'oversize', 'unreadable', 'refused',
])
def test_delete_receipt_can_supply_missing_loss_evidence(receipt, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.max_response_bytes = 1024
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocated = []

    def allocate(_request):
        api_stub.isolate_id = next_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        headers = {} if receipt == 'recent-clock-only' else {'Date': SERVER_DATE}
        return httpx.Response(202, headers=headers, json=isolate_payload(api_stub))

    def reject(_request):
        if receipt in ('external-destruction', 'conflicting-clocks', 'regressed-clock'):
            threading.Event().wait(0.35)
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    class InterruptedBody(httpx.SyncByteStream):
        def __iter__(self):
            raise httpx.ReadError('Lost the successful DELETE response body.')

    def delete(_request):
        if receipt in ('external-destruction', 'recent-clock-only', 'invalid-timestamp', 'conflicting-clocks', 'regressed-clock'):
            date = {'conflicting-clocks': '12:00:23', 'regressed-clock': '12:00:19'}.get(receipt, '12:00:21')
            destroyed_at = {'invalid-timestamp': 'invalid', 'regressed-clock': '2026-12-08T12:00:20.100Z'}.get(receipt, '2026-12-08T12:00:20.800Z')
            return httpx.Response(202, headers={'Date': f'Tue, 08 Dec 2026 {date} GMT'}, json=isolate_payload(
                api_stub, 'destroyed', destroyed_at=destroyed_at,
            ))
        payload = isolate_payload(api_stub, 'destroying', error='agent_lease_expired')
        if receipt == 'wrong-isolate':
            payload['id'] = next_id
        elif receipt == 'wrong-state':
            payload['status'] = 'failed'
        elif receipt == 'oversize':
            payload['ignored'] = 'data' * 1024
        elif receipt == 'unreadable':
            return httpx.Response(202, stream=InterruptedBody())
        elif receipt == 'refused':
            return httpx.Response(403)
        return httpx.Response(202, json=payload)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = reject
    api_stub.routes['GET', path] = lambda _request: httpx.Response(503)
    api_stub.routes['DELETE', path] = delete
    if receipt in ('loss', 'external-destruction', 'recent-clock-only'):
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocated == [first_id, next_id]
    else:
        with pytest.raises(APIError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert caught.value.status_code == (403 if receipt == 'refused' else 409)
        assert allocated == [first_id]
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('failure', 'proof'), [
    *[(failure, proof) for failure in ('connect-error', 'connect-timeout', 'pool-timeout', 'missing-ack', 'mixed') for proof in ('get', 'delete')],
    ('connect-error', None),
])
def test_transport_failure_before_sending_is_only_retried_when_lease_loss_is_confirmed(failure, proof, configured, api_stub):
    configured.settings.retry_attempts = 2 if failure == 'mixed' else 1
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocations = []
    attempts = []

    def allocate(_request):
        api_stub.isolate_id = next_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        attempts.append(request.headers['Idempotency-Key'])
        error = {
            'connect-error': httpx.ConnectError, 'connect-timeout': httpx.ConnectTimeout, 'pool-timeout': httpx.PoolTimeout,
            'missing-ack': httpx.ReadError, 'mixed': httpx.ReadError if len(attempts) == 1 else httpx.ConnectTimeout,
        }[failure]
        raise error('Could not confirm the submission.', request=request)

    def inspect(_request):
        if proof == 'get':
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(503)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(
        api_stub, 'destroying', error='agent_lease_expired' if proof == 'delete' else None,
    ))
    if proof is not None and failure not in ('missing-ack', 'mixed'):
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert allocations == [first_id, next_id]
    else:
        with pytest.raises(ServerUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert caught.value.idempotency_key == attempts[0]
        assert allocations == [first_id]
    assert len(attempts) == configured.settings.retry_attempts
    assert len(set(attempts)) == 1


def test_rejection_in_the_fractional_expiry_second_retries_on_a_fresh_isolate(configured, api_stub):
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    isolate_ids = iter((first_id, replacement_id))

    def allocate(_request):
        api_stub.isolate_id = next(isolate_ids)
        expires_at = SUBSECOND_EXPIRY if api_stub.isolate_id == first_id else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': 'Tue, 08 Dec 2026 12:00:00 GMT'}, json=isolate_payload(api_stub, expires_at=expires_at))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, headers={'Date': SERVER_DATE}, json={'detail': 'Isolate is not ready'})
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
    assert configured.run('work', state=b'state', infrastructure_retries=1).success
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [
        f'{path}/commands', f'/v1/isolates/{replacement_id}/commands',
    ]


@pytest.mark.parametrize(('stage', 'status', 'expected'), [
    ('submit', 503, ServerUnavailableError),
    ('poll', 503, IsolateUnavailableError),
    ('poll', 403, PermissionDeniedError),
    ('poll', 422, APIError),
    ('poll', 200, None),
    ('provision', 503, IsolateLeaseExpiredError),
    ('provision', 200, IsolateLeaseExpiredError),
])
def test_lease_loss_racing_with_a_request_preserves_its_intended_outcome(stage, status, expected, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.renew_interval = 0.01
    configured.settings.retry_attempts = 1
    request_started = threading.Event()
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def respond(_request):
        request_started.set()
        assert tracked_leases[0].stop.wait(2)
        assert isinstance(tracked_leases[0].failure, IsolateLeaseExpiredError)
        if stage == 'provision' and status == 200:
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', expires_at=PAST_EXPIRY))
        if status == 200:
            return result(api_stub, 'isolate_failed', error='agent_lease_expired', returncode=None)
        return httpx.Response(status)

    def renew(_request):
        if request_started.is_set() and threading.current_thread() is not tracked_leases[0].thread:
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        expires_at = PAST_EXPIRY if request_started.is_set() else LIVE_EXPIRY
        state = 'provisioning' if stage == 'provision' else 'ready'
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, state, expires_at=expires_at))

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', expires_at=PAST_EXPIRY))
    if stage == 'provision':
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'provisioning'))
        api_stub.routes['GET', path] = respond
    elif stage == 'submit':
        api_stub.routes['POST', f'{path}/commands'] = respond
    else:
        api_stub.routes['POST', '/v1/commands/results'] = respond
        if expected is IsolateUnavailableError:
            api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))
            api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)

    if expected is None:
        output = configured.run('work', state=b'state', infrastructure_retries=0)
        assert output.status == 'isolate_failed'
        assert output.error == 'agent_lease_expired'
    else:
        with pytest.raises(expected) as caught:
            configured.run('work', state=b'state', infrastructure_retries=0)
        if expected is APIError:
            assert caught.value.status_code == status
        elif expected is IsolateUnavailableError:
            assert type(caught.value) is IsolateUnavailableError
            assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert len(tracked_leases) == 1
    assert type(tracked_leases[0].failure) is (IsolateLostError if expected is None else IsolateLeaseExpiredError)


@pytest.mark.parametrize(('status', 'reason', 'server_status', 'expected'), [
    ('obsolete', 'agent_lease_expired', 'ready', IsolateLostError),
    ('obsolete', 'lease_expired', 'ready', IsolateLostError),
    ('obsolete', None, 'destroyed', IsolateLostError),
    ('failed', 'snapshot_failed', 'ready', IsolateUnavailableError),
    ('failed', 'agent_restarted', 'ready', IsolateUnavailableError),
])
def test_snapshot_failure_is_infrastructure_only_with_confirmed_loss(status, reason, server_status, expected, configured, api_stub):  # noqa: PLR0913
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = lambda _request: httpx.Response(200, json={
        'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'status': status, 'error': reason,
    })
    api_stub.routes['GET', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(
        200, json=isolate_payload(api_stub, server_status),
    )
    with configured.scope as isolate:
        with pytest.raises(expected) as caught:
            isolate.read()
        assert type(caught.value) is expected
        if expected is not IsolateUnavailableError:
            with pytest.raises(expected):
                isolate.run('next')


@pytest.mark.parametrize('during_worker_failure', [False, True])
def test_terminal_failed_snapshot_can_confirm_loss_with_a_fresh_isolate_state(during_worker_failure, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    snapshot_started = threading.Event()

    def renew(_request):
        if snapshot_started.is_set():
            if during_worker_failure:
                return httpx.Response(503)
            if threading.current_thread() is tracked_leases[0].thread:
                # The worker's renewal stays accepted while the failed snapshot owns the confirmation:
                # a concurrent 409 would let the rejection confirm the loss first and skew the census.
                return httpx.Response(200, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))

    def submit(_request):
        snapshot_started.set()
        if during_worker_failure:
            assert tracked_leases[0].stop.wait(2)
        return httpx.Response(202, json={'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot'})

    def inspect(_request):
        if during_worker_failure:
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/snapshots'] = submit
    def operation(_request):
        return httpx.Response(200, json={
            'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'failed', 'error': 'snapshot_failed',
        })

    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = operation
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', expires_at=SUBSECOND_EXPIRY))
    expected = IsolateLostError if during_worker_failure else IsolateLeaseExpiredError
    with configured.scope as isolate, pytest.raises(expected) as caught:
        isolate.read()
    assert type(caught.value) is expected
    assert sum(r.method == 'GET' and r.url.path == path for r in api_stub.requests) == (1 if during_worker_failure else 3)


@pytest.mark.parametrize(('cause', 'lease_failure'), [('confirmed-ttl', IsolateLeaseExpiredError), ('host-loss', IsolateLostError)])
@pytest.mark.parametrize('finished', [False, True])
def test_dated_snapshot_failure_is_preserved_despite_confirmed_lease_loss(cause, lease_failure, finished, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    operation = {'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot'}
    late_date = {'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'}
    polling = threading.Event()

    def renew(_request):
        assert polling.wait(2)
        return httpx.Response(409, headers=late_date, json={'detail': 'Isolate is no longer renewable'})

    def poll(_request):
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        if finished:
            return httpx.Response(200, json={**operation, 'status': 'failed', 'finished_at': '2026-12-08T12:00:20.450Z'})
        return httpx.Response(200, json={**operation, 'status': 'accepted'})

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY),
    )
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(202, json={**operation, 'status': 'pending'})
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = poll
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=late_date, json=isolate_payload(
        api_stub, 'ready' if cause == 'confirmed-ttl' else 'failed', expires_at=SUBSECOND_EXPIRY,
        error='agent_lease_expired' if cause == 'host-loss' else None,
    ))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(
        202, headers=late_date, json=isolate_payload(api_stub, 'destroying', expires_at=SUBSECOND_EXPIRY),
    )
    expected = IsolateUnavailableError if finished else lease_failure
    with configured.scope as isolate:
        with pytest.raises(expected) as caught:
            isolate.read()
        assert type(caught.value) is expected
        assert type(tracked_leases[0].loss) is lease_failure


@pytest.mark.parametrize(('action', 'diagnosis'), [
    ('commands', 'expiry'), ('commands', 'host-loss'), ('commands', 'unavailable'),
    ('snapshots', 'expiry'), ('snapshots', 'host-loss'), ('snapshots', 'unavailable'), ('snapshots', 'completed-after-probe'),
])
def test_pending_operation_can_confirm_loss_after_a_failed_renewal(action, diagnosis, configured, api_stub, tracked_leases):  # noqa: PLR0915
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    ids = iter((first_id, replacement_id))
    operation_started = threading.Event()
    probes = []
    polls = []

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        expiry = SUBSECOND_EXPIRY if api_stub.isolate_id == first_id else LIVE_EXPIRY
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))

    def renew(_request):
        if probes:
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        if operation_started.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))

    def inspect(request):
        probes.append(request)
        if diagnosis == 'unavailable':
            return httpx.Response(503)
        if diagnosis in ('host-loss', 'completed-after-probe'):
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))

    def poll(request):
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='replacement ran')
        polls.append(request)
        operation_started.set()
        assert tracked_leases[0].stop.wait(2)
        if action == 'snapshots':
            if diagnosis == 'completed-after-probe' and tracked_leases[0].loss is not None:
                return httpx.Response(200, json={'id': api_stub.operation_id, 'status': 'completed', 'artifact_id': api_stub.artifact_id})
            return httpx.Response(200, json={'id': api_stub.operation_id, 'status': 'accepted'})
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'queued' if diagnosis == 'expiry' else 'running', 'result': None}])

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', '/v1/commands/results'] = poll
    if diagnosis == 'expiry':
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = poll
    if action == 'commands':
        expected = ServerUnavailableError if diagnosis == 'unavailable' else IsolateUnavailableError
        with pytest.raises(expected) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is expected
        if diagnosis == 'expiry':
            assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
        assert len(tracked_leases) == 1
    elif diagnosis == 'completed-after-probe':
        with configured.scope as isolate:
            assert isolate.read() == api_stub.content
    else:
        expected = {'expiry': IsolateLeaseExpiredError, 'host-loss': IsolateLostError, 'unavailable': ServerUnavailableError}[diagnosis]
        with configured.scope as isolate, pytest.raises(expected) as caught:
            isolate.read()
        assert type(caught.value) is expected
    expected_probes = 3 if diagnosis == 'expiry' else 1
    assert len(probes) == expected_probes
    assert polls
    assert all(request.url.path == polls[0].url.path and request.content == polls[0].content for request in polls)


@pytest.mark.parametrize('mismatch', ['isolate', 'kind'])
def test_snapshot_cannot_report_loss_for_a_different_operation(mismatch, configured, api_stub):
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = lambda _request: httpx.Response(200, json={
        'id': api_stub.operation_id, 'isolate_id': str(uuid4()) if mismatch == 'isolate' else api_stub.isolate_id,
        'kind': 'snapshot' if mismatch == 'isolate' else 'run', 'status': 'obsolete', 'error': 'isolate_lost',
    })
    with configured.scope as isolate, pytest.raises(ProtocolError):
        isolate.read()


@pytest.mark.parametrize(('state', 'expected'), [('ready', APIError), ('failed', IsolateLostError)])
def test_snapshot_agent_admission_conflict_checks_whether_the_isolate_was_lost(state, expected, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(409, json={'detail': 'Agent is not accepting work'})
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, state, error='agent_lease_expired'))
    with configured.scope as isolate, pytest.raises(expected) as caught:
        isolate.read()
    assert type(caught.value) is expected
    assert not any(r.url.path.startswith('/v1/operations/') for r in api_stub.requests)


@pytest.mark.parametrize(('date', 'expiry', 'expired'), [
    (SERVER_DATE, SUBSECOND_EXPIRY, False),
    (None, PAST_EXPIRY, False),
    ('Tue, 08 Dec 2026 12:00:22 GMT', SUBSECOND_EXPIRY, True),
])
def test_snapshot_admission_conflict_requires_server_evidence_of_expiry(date, expiry, expired, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    if expired:
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))
        api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(409, json={'detail': 'Agent is not accepting work'})
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers={} if date is None else {'Date': date}, json=isolate_payload(api_stub, expires_at=expiry),
    )
    with configured.scope as isolate:
        with pytest.raises(IsolateLeaseExpiredError if expired else APIError) as caught:
            isolate.read()
        if not expired:
            assert caught.value.status_code == 409
            assert isolate.run('work').success
        else:
            recorded = isolate._lease.loss
            assert isinstance(recorded, IsolateLeaseExpiredError)
            assert recorded is not caught.value
            assert recorded._lease_expires_at == caught.value._lease_expires_at
            assert recorded._evidence == caught.value._evidence


@pytest.mark.parametrize(('action', 'during_probe', 'late_loss'), [
    *[(action, during_probe, False) for action in ('command', 'snapshot') for during_probe in (False, True)],
    ('command', True, True),
])
def test_confirmed_expiry_survives_a_later_rejection_or_obsolete_snapshot(action, during_probe, late_loss, configured, api_stub):
    configured.settings.renew_interval = 0.01
    path = f'/v1/isolates/{api_stub.isolate_id}'
    request_started = threading.Event()

    def renew(_request):
        expiry = PAST_EXPIRY if request_started.is_set() else LIVE_EXPIRY
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(
        api_stub, 'destroying', expires_at=PAST_EXPIRY, error='agent_lease_expired' if late_loss else None,
    ))
    with configured.scope as isolate:
        def expire_lease():
            request_started.set()
            assert isolate._lease.stop.wait(2)

        def probe(_request):
            expire_lease()
            return httpx.Response(503)

        def respond(_request):
            if not during_probe:
                expire_lease()
            if action == 'command':
                return httpx.Response(409, json={'detail': 'Isolate is not ready'})
            return httpx.Response(200, json={'id': api_stub.operation_id, 'status': 'obsolete'})

        configured.settings.retry_attempts = 1
        api_stub.routes['GET', path] = probe
        route = ('POST', f'{path}/commands') if action == 'command' else ('GET', f'/v1/operations/{api_stub.operation_id}')
        api_stub.routes[route] = respond
        operation = (lambda: isolate.run('work')) if action == 'command' else isolate.read
        expected = IsolateLostError if late_loss else IsolateLeaseExpiredError
        with pytest.raises(expected) as caught:
            operation()
        assert type(caught.value) is expected
    assert sum(r.method == 'GET' and r.url.path == path for r in api_stub.requests) == (2 if action == 'snapshot' else 2 + int(during_probe) - int(late_loss))


@pytest.mark.parametrize(('entrypoint', 'cleanup_status'), [
    ('run', 404), ('run', 503), ('chain', 202), ('chain', 404), ('chain', 503),
])
@pytest.mark.parametrize(('terminal', 'reason'), [
    ('isolate_failed', 'agent_lease_expired'),
    ('isolate_failed', 'cancellation_unconfirmed'),
    ('cancelled', 'isolate_expired'),
    ('cancelled', 'isolate_deleted'),
])
def test_terminal_isolate_failure_survives_cleanup_and_ends_the_chain(entrypoint, cleanup_status, terminal, reason, configured, api_stub):  # noqa: PLR0913
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(
        api_stub, terminal, error=reason, returncode=None, stderr='failure detail',
    )
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': terminal, 'cancel_reason': reason,
    }])
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(cleanup_status)
    if entrypoint == 'run':
        output = configured.run('first', state=b'state', infrastructure_retries=1)
    else:
        output, = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert output.status == terminal
    assert output.error == reason
    assert output.stderr == 'failure detail'
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('entrypoint', 'renew_status'), [('run', 409), ('chain', 409), ('pool', 409), ('reuse-pool', 409), ('run', 503)])
def test_an_unresolved_command_with_a_pending_expiry_cancellation_is_not_replayed(entrypoint, renew_status, configured, api_stub, tracked_leases):
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    isolate_ids = iter((first_id, replacement_id))
    first_poll = threading.Event()

    def allocate(_request):
        api_stub.isolate_id = next(isolate_ids)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def renew(_request):
        if first_poll.is_set():
            return httpx.Response(renew_status, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(_request):
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='completed on replacement')
        first_poll.set()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'cancel_requested', 'result': None}])

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': first_id, 'status': 'cancel_requested', 'cancel_reason': 'isolate_expired',
    }])

    if entrypoint in ('pool', 'reuse-pool'):
        pool = configured.pool(size=1, reuse=entrypoint == 'reuse-pool', state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('work')
        finally:
            pool.kill()
        error = future.exception
        assert not future.results
    else:
        invoke = configured.chain if entrypoint == 'chain' else configured.run
        with pytest.raises(IsolateUnavailableError) as caught:
            invoke('work', state=b'state', infrastructure_retries=1)
        error = caught.value
    assert type(error) is IsolateUnavailableError
    assert isinstance(error.__cause__, IsolateLeaseExpiredError)
    assert type(tracked_leases[0].loss) is IsolateLeaseExpiredError
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands']


@pytest.mark.parametrize('entrypoint', ['run', 'reuse-pool'])
@pytest.mark.parametrize(('source', 'state', 'reason'), [
    ('unavailable', None, None), ('status-after-delete', 'queued', None), ('result', 'queued', None),
    ('status-after-delete', 'dispatched', None), ('result', 'dispatched', None),
    ('status-before-delete', 'running', None), ('status-after-delete', 'running', None),
    ('result', 'running', None), ('result', 'cancel_requested', None),
    ('cancel-response', 'cancel_requested', 'user'),
    ('status-after-delete', 'cancel_requested', 'timeout'),
    ('status-after-delete', 'cancel_requested', 'isolate_expired'),
])
def test_expiry_preserves_an_accepted_command_with_an_unknown_result(entrypoint, source, state, reason, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    expiry = '2026-12-08T12:00:30.250Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    polling = threading.Event()
    deleting = threading.Event()
    allocations = []
    receipt = {'id': api_stub.command_id, 'isolate_id': first_id, 'status': state, 'cancel_reason': reason}

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, expires_at=LIVE_EXPIRY if api_stub.isolate_id == replacement_id else expiry,
        ))

    def renew(_request):
        if polling.is_set():
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def poll(request):
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='replacement result')
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        if source == 'result' and deleting.is_set():
            return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': state, 'result': None}])
        return httpx.Response(503)

    def status(_request):
        if source == ('status-after-delete' if deleting.is_set() else 'status-before-delete'):
            return httpx.Response(200, json=[receipt])
        return httpx.Response(503)

    def delete(_request):
        deleting.set()
        return httpx.Response(503)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = status
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(202, json=[receipt]) if source == 'cancel-response' else httpx.Response(503)

    def invoke():
        if entrypoint == 'run':
            return configured.run('work', state=b'state', infrastructure_retries=1)
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('work')
        finally:
            pool.kill()
        if future.exception is not None:
            raise future.exception
        return future.results[0]

    with pytest.raises(IsolateUnavailableError) as caught:
        invoke()
    assert type(caught.value) is IsolateUnavailableError
    assert type(caught.value.__cause__) is IsolateLeaseExpiredError
    assert allocations == [first_id]
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize('entrypoint', ['run', 'reuse-pool'])
@pytest.mark.parametrize('case', [
    'deleted', 'deleted-unreadable', 'deleted-ack-lost', 'racing-delete', 'external-observed', 'external-race', 'started',
    'fallback-user', 'fallback-user-unreadable',
])
def test_retirement_preserves_terminal_cancellation(entrypoint, case, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    expiry = '2026-12-08T12:00:30.250Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    polling = threading.Event()
    allocations = []
    reason = 'user' if case == 'external-observed' else None
    lost_delete_ack = case == 'deleted-ack-lost'
    started_at = '2026-12-08T12:00:20.100Z' if case == 'started' else None
    delete_isolate = API.delete_isolate

    def retire(api, isolate_id, *, inspect):
        nonlocal reason
        if case == 'racing-delete' and isolate_id == first_id:
            assert reason is None
            reason = 'isolate_deleted'  # Another client completes DELETE before this request is sent.
        return delete_isolate(api, isolate_id, inspect=inspect)

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, expires_at=expiry if api_stub.isolate_id == first_id else LIVE_EXPIRY,
        ))

    def renew(_request):
        if polling.is_set():
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def poll(_request):
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='replacement')
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        if reason is not None and case not in ('external-observed', 'deleted-unreadable', 'fallback-user-unreadable'):
            return result(api_stub, 'cancelled', error=reason, returncode=None, stdout=None, stderr=None)
        return httpx.Response(503)

    def status():
        outcome = 'cancelled' if reason is not None else 'running' if started_at else 'queued'
        return {
            'id': api_stub.command_id, 'isolate_id': first_id, 'status': outcome,
            'cancel_reason': reason, 'started_at': started_at,
        }

    def cancel(_request):
        nonlocal reason
        reason = reason or 'user'
        return httpx.Response(202, json=[status()])

    def delete(request):
        nonlocal reason
        if case.startswith('fallback-user'):
            return httpx.Response(503)
        # If a separate client cancels just before DELETE, the server preserves its cause.
        reason = reason or ('user' if case == 'external-race' else 'isolate_deleted')
        if lost_delete_ack:
            raise httpx.ReadError('The deletion acknowledgement was lost.', request=request)
        return httpx.Response(202, headers=headers, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    monkeypatch.setattr(API, 'delete_isolate', retire)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[status()])
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _request: httpx.Response(200, json={**status(), 'dispatched_at': started_at})

    def invoke():
        if entrypoint == 'run':
            return configured.run('work', state=b'state', infrastructure_retries=1)
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('work')
        finally:
            pool.kill()
        if future.exception is not None:
            raise future.exception
        return future.results[0]

    if case in ('external-observed', 'deleted-unreadable', 'fallback-user-unreadable'):
        with pytest.raises(IsolateUnavailableError) as caught:
            invoke()
        assert not isinstance(caught.value, InfrastructureError)
    else:
        output = invoke()
        assert output.status == 'cancelled'
        assert output.error == ('user' if case in ('external-race', 'fallback-user') else 'isolate_deleted')
    assert allocations == [first_id]
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1
    cancels = [r for r in api_stub.requests if r.url.path == '/v1/commands/cancel']
    assert len(cancels) == int(lost_delete_ack or case.startswith('fallback-user'))


@pytest.mark.parametrize('entrypoint', ['chain', 'reuse-pool'])
@pytest.mark.parametrize('initial_outcome', ['external-user', 'diagnostic-user', 'external-completed', 'diagnostic-completed', 'completed'])
def test_expiry_preserves_a_prefix_with_reported_user_cancellation(entrypoint, initial_outcome, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    completion_wins = initial_outcome.endswith('-completed')
    configured.settings.retry_attempts = 2 if completion_wins else 1
    configured.settings.retry_backoff = 0
    first, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first}'
    expiry = '2026-12-08T12:00:20.450Z'
    allocations, submissions = [], []
    canceled = threading.Event()
    schedule, abort = _Lease._schedule_renewal, _Lease.abort
    cancellation_sent = False
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def defer_renewal(lease, reply, payload):
        schedule(lease, reply, payload)
        if lease.isolate_id == first:
            lease.renew_at = lease.deadline + 1

    def race_with_another_client(lease, pending):
        if initial_outcome.startswith('external-'):
            canceled.set()
        abort(lease, pending)

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        lease_expiry = expiry if api_stub.isolate_id == first else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=lease_expiry))

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if command == 'second':
            timer_paused.clear()
            assert tracked_leases[0].stop.wait(2)
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'isolate_id': first, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY})

    def status():
        if completion_wins:
            state = 'completed' if cancellation_sent else 'running'
        else:
            state = 'cancelled' if canceled.is_set() else 'completed' if initial_outcome == 'completed' else 'queued'
        return {'id': api_stub.command_id, 'isolate_id': first, 'status': state, 'cancel_reason': 'user' if canceled.is_set() else None}

    def cancel(request):
        nonlocal cancellation_sent
        canceled.set()
        if completion_wins and not cancellation_sent:
            cancellation_sent = True
            raise httpx.ReadError('The first cancellation acknowledgement was lost.', request=request)
        return httpx.Response(202, json=[status()])

    def poll(_request):
        if api_stub.isolate_id == replacement or initial_outcome == 'completed' or (completion_wins and cancellation_sent):
            return result(api_stub, stdout='completed')
        if canceled.is_set():
            return result(api_stub, 'cancelled', returncode=None, stdout=None, stderr=None, error='user')
        return httpx.Response(503)

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', defer_renewal)
    monkeypatch.setattr(_Lease, 'abort', race_with_another_client)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[status()])
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel

    def invoke():
        if entrypoint == 'chain':
            return configured.chain('first', 'second', state=b'state', infrastructure_retries=1)
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(['first', 'second'])
        finally:
            pool.kill()
        if future.exception is not None:
            raise future.exception
        return future.results

    if initial_outcome == 'completed':
        assert len(invoke()) == 2
        assert allocations == [first, replacement]
    else:
        with pytest.raises(IsolateChainInterruptedError) as caught:
            invoke()
        assert [(step.status, step.error) for step in caught.value.results] == ([('completed', None)] if completion_wins else [('cancelled', 'user')])
        assert allocations == [first]
    assert submissions == ['first', 'second']


@pytest.mark.parametrize('user_canceled', [False, True])
def test_expiry_retry_keeps_the_user_cancellation_observed_before_a_watchdog_timeout(user_canceled, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.command_timeout = 1
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    command_id = api_stub.command_id
    path = f'/v1/isolates/{first}'
    expiry = '2026-12-08T12:00:22.800Z'
    base = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    start = perf_counter()
    phase = 20.
    allocations = []
    cancel_token, sent, release_cancel = (threading.Event() for _ in range(3))
    finished = False
    token = ConditionToken(cancel_token.is_set, caching=False)
    schedule = _Lease._schedule_renewal
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() - start + phase, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)

    def headers():
        return {'Date': format_datetime(base + timedelta(seconds=clock.perf_counter()), usegmt=True)}

    def defer_renewal(lease, reply, payload):
        schedule(lease, reply, payload)
        if lease.isolate_id == first:
            lease.renew_at = lease.deadline + 1

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else first
        allocations.append(api_stub.isolate_id)
        version = expiry if api_stub.isolate_id == first else LIVE_EXPIRY
        return httpx.Response(202, headers=headers(), json=isolate_payload(api_stub, expires_at=version))

    def submit(request):
        nonlocal phase
        if json.loads(request.content)['command'] == 'second':
            phase = 22.91
            return httpx.Response(409, headers=headers(), json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': command_id, 'isolate_id': first, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        nonlocal phase
        if api_stub.isolate_id == replacement:
            return result(api_stub, stdout='replacement')
        if finished:
            return result(api_stub, 'timed_out', returncode=None, stdout='first output', error='timeout')
        if not sent.is_set():
            phase = 20.9
            cancel_token.set()
            assert sent.wait(2)
            cancel_token.clear()
        return httpx.Response(503)

    def cancel(_request):
        sent.set()
        assert release_cancel.wait(2)
        return httpx.Response(503)  # Another client can still commit a cancellation.

    identity = {'id': command_id, 'isolate_id': first, 'started_at': '2026-12-08T12:00:20.100Z'}

    def detail(_request):
        nonlocal phase, finished
        release_cancel.set()
        if not finished:
            phase, finished = 21.15, True
        history = {} if user_canceled else {'cancel_requested_at': None}
        return httpx.Response(200, headers=headers(), json={**identity, **history, 'status': 'timed_out', 'cancel_reason': 'timeout'})

    def status(request):
        if user_canceled and not finished:
            state = {**identity, 'status': 'cancel_requested', 'cancel_reason': 'user'}
        else:
            state = detail(request).json()
        return httpx.Response(200, headers=headers(), json=[state])

    monkeypatch.setattr(_Lease, '_schedule_renewal', defer_renewal)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = status
    api_stub.routes['GET', f'/v1/commands/{command_id}'] = detail
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers(), json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, headers=headers(), json=isolate_payload(api_stub, 'destroying', expires_at=expiry))
    if user_canceled:
        with pytest.raises(IsolateChainInterruptedError) as caught:
            configured.chain('first', 'second', state=b'state', token=token, infrastructure_retries=1)
        assert [(step.status, step.error, step.stdout) for step in caught.value.results] == [('timed_out', 'timeout', 'first output')]
        assert caught.value.results[0]._cancellation_reported is True
    else:
        outputs = configured.chain('first', 'second', state=b'state', token=token, infrastructure_retries=1)
        assert [step.stdout for step in outputs] == ['replacement', 'replacement']
    assert allocations == ([first] if user_canceled else [first, replacement])


@pytest.mark.parametrize('entrypoint', ['chain', 'reuse-pool'])
@pytest.mark.parametrize(('history', 'scenario', 'blocks_retry'), [
    pytest.param({'cancel_requested_at': None}, 'ordinary', False, id='guest-timeout'),
    pytest.param({'cancel_requested_at': None}, 'late-history', False, id='late-guest-timeout'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:20.900Z'}, 'rotated-token', True, id='history-denied-after-token-rotation'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:21.100Z'}, 'ordinary', False, id='watchdog'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:20.900Z'}, 'ordinary', True, id='early-cancel'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:20.900Z'}, 'late-history', True, id='late-early-cancel'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:20.900Z', 'started_at': None}, 'ordinary', True, id='no-recorded-start'),
    pytest.param({'cancel_requested_at': 'invalid'}, 'ordinary', False, id='invalid-time'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:20.900Z', 'timeout_seconds': None}, 'ordinary', False, id='missing-timeout'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:30.600Z'}, 'controller-tick', True, id='expiry-cancel'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:21.100Z'}, 'controller-tick', False, id='watchdog-before-expiry'),
    pytest.param({'cancel_requested_at': '2026-12-08T12:00:30.600Z'}, 'replayed-receipt', True, id='expiry-cancel-in-replayed-receipt'),
])
def test_expiry_retry_reads_the_cancellation_history_of_a_timed_out_step(entrypoint, history, scenario, blocks_retry, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.command_timeout = 1
    replayed_receipt = scenario == 'replayed-receipt'
    rotated_token = scenario == 'rotated-token'
    configured.settings.retry_attempts = 2 if replayed_receipt else 1
    controller_ticked = scenario in ('controller-tick', 'replayed-receipt')
    if controller_ticked:
        configured.settings.renew_interval = 0.02
    original, replacement = api_stub.isolate_id, str(uuid4())
    first, next_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{original}'
    expiry = '2026-12-08T12:00:30.500Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    retired = False
    lookup_started, deliver_expiry = threading.Event(), threading.Event()
    allocations, submissions, history_reads = [], [], []
    prefix = {
        'id': first, 'isolate_id': original, 'status': 'timed_out', 'cancel_reason': 'timeout',
        'started_at': '2026-12-08T12:00:20.100Z',
        'finished_at': '2026-12-08T12:00:30.850Z' if controller_ticked else '2026-12-08T12:00:21.200Z',
    }

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else original
        allocations.append(api_stub.isolate_id)
        version = expiry if api_stub.isolate_id == original else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=version))

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if replayed_receipt and api_stub.isolate_id == original and command == 'first':
            if submissions.count('first') == 1:
                raise httpx.ReadTimeout('The submission acknowledgement was lost.', request=request)
            assert lookup_started.wait(2)
            return httpx.Response(202, headers=late, json={**prefix, 'timeout_seconds': 1, **history})
        if api_stub.isolate_id == original and command == 'second':
            if controller_ticked:
                deliver_expiry.set()
                assert tracked_leases[0].stop.wait(2)
            return httpx.Response(409, headers=late, json={'detail': 'Isolate is not ready'})
        command_id = first if api_stub.isolate_id == original else next_id
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        if json.loads(request.content)['ids'] == [first]:
            if controller_ticked:
                assert lookup_started.wait(2)
            return result(api_stub, 'timed_out', returncode=None, stdout='original output')
        return result(SimpleNamespace(command_id=next_id), stdout='replacement output')

    def inspect(_request):
        status = 'ready'
        if controller_ticked:
            if lookup_started.is_set():
                status = 'destroying'
            else:
                # The renewal rejection's GET read an expired lease before the controller tick.
                lookup_started.set()
                assert deliver_expiry.wait(2)
        return httpx.Response(200, headers=late, json=isolate_payload(api_stub, status, expires_at=expiry))

    def read_history(request):
        history_reads.append(retired)
        if rotated_token:
            assert request.headers['Authorization'] == 'Bearer valid-token'
            assert tracked_leases[0].loss._evidence == _LossEvidence.CONFIRMED_LEASE_EXPIRY
            return httpx.Response(401 if retired else 503)
        if replayed_receipt or (scenario == 'late-history' and not retired):
            return httpx.Response(503)
        return httpx.Response(200, headers=late, json={**prefix, 'timeout_seconds': 1, **history})

    def delete(_request):
        nonlocal retired
        retired = True
        if rotated_token:
            monkeypatch.setenv('MUTACOMP_TOKEN', 'rotated-token')
        return httpx.Response(202, headers=late, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{replacement}/commands'] = submit
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: (
        httpx.Response(401) if rotated_token and retired else httpx.Response(200, headers=late, json=[prefix])
    )
    api_stub.routes['GET', f'/v1/commands/{first}'] = read_history

    def invoke():
        if entrypoint == 'chain':
            return configured.chain('first', 'second', state=b'state', infrastructure_retries=1)
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(['first', 'second'])
        finally:
            pool.kill()
        if future.exception is not None:
            raise future.exception
        return future.results

    if blocks_retry:
        expected = InvalidTokenError if rotated_token else IsolateChainInterruptedError
        with pytest.raises(expected) as caught:
            invoke()
        assert [(step.status, step.stdout) for step in caught.value.results] == [('timed_out', 'original output')]
        assert allocations == [original]
        assert submissions == (['first', 'first', 'second'] if replayed_receipt else ['first', 'second'])
    else:
        assert [step.stdout for step in invoke()] == ['replacement output', 'replacement output']
        assert allocations == [original, replacement]
        assert submissions == ['first', 'second', 'first', 'second']
    if scenario in ('late-history', 'rotated-token'):
        assert history_reads == [False, True]


@pytest.mark.parametrize('entrypoint', ['chain', 'reuse-pool'])
@pytest.mark.parametrize('cancel_after_expiry', [False, True])
@pytest.mark.parametrize('ack_retry', [False, True])
def test_terminal_timeout_metadata_survives_an_overlapping_cancel_ack(configured, api_stub, tracked_leases, cancel_after_expiry, entrypoint, ack_retry):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 2 if ack_retry else 1
    configured.settings.command_timeout = 1
    configured.settings.renew_interval = 3
    original, replacement = api_stub.isolate_id, str(uuid4())
    command_id, retried = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{original}'
    expiry = '2026-12-08T12:00:30.500Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    queued_headers = {'Date': SERVER_DATE}
    started = '2026-12-08T12:00:19.100Z'
    cancellation = None if ack_retry else '2026-12-08T12:00:20.110Z'
    if cancel_after_expiry:
        cancellation = '2026-12-08T12:00:30.600Z'
    # The isolate's row may still be ready after expiry while the controller's tick is delayed.
    # A different user can request cancellation; the run reports its guest watchdog timeout.
    timed_out = {
        'id': command_id, 'isolate_id': original, 'status': 'timed_out', 'terminal': True,
        'cancel_reason': 'timeout', 'started_at': started, 'finished_at': '2026-12-08T12:00:30.900Z',
    }
    cancelling = threading.Event()
    finish_cancel = threading.Event()
    history_completed = threading.Event()
    allocations, attempts, history_available = [], [], []

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else original
        allocations.append(api_stub.isolate_id)
        clock = {'Date': 'Tue, 08 Dec 2026 12:00:10 GMT'}
        lease = expiry if api_stub.isolate_id == original else LIVE_EXPIRY
        return httpx.Response(202, headers=clock, json=isolate_payload(api_stub, expires_at=lease))

    def submit(request):
        command = json.loads(request.content)['command']
        attempts.append(command)
        if api_stub.isolate_id == original and command == 'second':
            return httpx.Response(409, headers=late, json={'detail': 'Isolate is not ready'})
        first = api_stub.isolate_id == original
        return httpx.Response(202, headers=queued_headers, json={
            'id': command_id if first else retried,
            'isolate_id': api_stub.isolate_id, 'status': 'queued',
            'queued_deadline': '2026-12-08T12:00:18.500Z' if first else LIVE_EXPIRY,
            'timeout_seconds': 1,
        })

    def poll(request):
        if json.loads(request.content)['ids'] != [command_id]:
            return result(SimpleNamespace(command_id=retried), stdout='retried')
        if history_completed.is_set():
            return result(api_stub, 'timed_out', returncode=None, stdout='first output')
        assert cancelling.wait(2)
        return httpx.Response(503)

    def cancel(_request):
        if ack_retry and not cancelling.is_set():
            cancelling.set()
            return httpx.Response(503)
        cancelling.set()
        assert finish_cancel.wait(2)
        return httpx.Response(202, headers=late, json=[timed_out])

    def detail(_request):
        history_available.append(not history_completed.is_set())
        if history_completed.is_set():
            return httpx.Response(503)
        pending = tracked_leases[0].pending
        assert pending is not None
        finish_cancel.set()
        assert pending.cancel_done.wait(2)
        assert pending.terminal_status is not None
        assert pending.terminal_status.timeout_cancel_requested_at is None
        history_completed.set()
        return httpx.Response(200, headers=late, json={
            **timed_out, 'cancel_requested_at': cancellation, 'timeout_seconds': 1,
        })

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{replacement}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, headers=late, json=[timed_out])
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['GET', f'/v1/commands/{command_id}'] = detail
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=late, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, headers=late, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    def invoke():
        if entrypoint == 'chain':
            return configured.chain('first', 'second', state=b'state', infrastructure_retries=1)
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(['first', 'second'])
        finally:
            pool.kill()
        if future.exception is not None:
            raise future.exception
        return future.results

    if cancel_after_expiry:
        with pytest.raises(IsolateChainInterruptedError) as caught:
            invoke()
        assert caught.value.results[0].stdout == 'first output'
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
        assert attempts == ['first', 'second']
        assert allocations == [original]
    else:
        assert [step.stdout for step in invoke()] == ['retried', 'retried']
        assert allocations == [original, replacement]
    assert history_available[0] is True


@pytest.mark.parametrize('entrypoint', ['chain', 'reuse-pool'])
@pytest.mark.parametrize('reason', ['timeout', 'user', 'isolate_expired'])
def test_stale_expiry_does_not_end_a_chain_after_an_ordinary_result(entrypoint, reason, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.request_timeout = 20
    configured.settings.retry_attempts = 1
    configured.settings.command_timeout = 1
    first_id = api_stub.command_id
    next_id = str(uuid4())
    isolate_id = api_stub.isolate_id
    path = f'/v1/isolates/{isolate_id}'
    expiry = '2026-12-08T12:00:30.500Z'
    externally_renewed = reason != 'isolate_expired'
    current_expiry = '2026-12-08T12:00:39.500Z' if externally_renewed else expiry
    later = {'Date': 'Tue, 08 Dec 2026 12:00:32 GMT'}
    delay = 0
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + delay, sleep=sleep)
    for module in (api_module, isolate_module, manager_module):
        monkeypatch.setattr(module, 'time', clock)
    commands = []
    status = 'timed_out' if reason == 'timeout' else 'cancelled'

    def submit(request):
        commands.append(json.loads(request.content)['command'])
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json={
            'id': first_id if commands[-1] == 'first' else next_id,
            'isolate_id': isolate_id, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        nonlocal delay
        if json.loads(request.content)['ids'] == [first_id]:
            delay = 12
            assert tracked_leases[0].stop.wait(2)
            return result(api_stub, status, returncode=None, stdout='first output', error=reason)
        return result(SimpleNamespace(command_id=next_id))

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry),
    )
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers=later, json=isolate_payload(api_stub, 'ready' if externally_renewed else 'destroying', expires_at=current_expiry),
    )
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(
        202, headers=later, json=isolate_payload(api_stub, 'destroying', expires_at=current_expiry),
    )
    prefix = {
        'id': first_id, 'isolate_id': isolate_id, 'status': status, 'cancel_reason': reason,
        'started_at': '2026-12-08T12:00:20.150Z',
        'finished_at': '2026-12-08T12:00:21.200Z' if externally_renewed else '2026-12-08T12:00:30.600Z',
    }
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, headers=later, json=[prefix])
    api_stub.routes['GET', f'/v1/commands/{first_id}'] = lambda _request: httpx.Response(
        200, headers=later, json={**prefix, 'timeout_seconds': 1, 'cancel_requested_at': None},
    )

    if entrypoint == 'chain':
        if externally_renewed:
            with pytest.raises(_LeaseStateUnconfirmedError) as caught:
                configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
            assert [step.stdout for step in caught.value.results] == ['first output']
        else:
            assert [step.stdout for step in configured.chain('first', 'next', state=b'state', infrastructure_retries=1)] == ['first output']
    else:
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(['first', 'next'])
        finally:
            pool.kill()
        if externally_renewed:
            assert isinstance(future.exception, _LeaseStateUnconfirmedError)
            assert [step.stdout for step in future.exception.results] == ['first output']
        else:
            assert future.exception is None
            assert [step.stdout for step in future.results] == ['first output']
    assert commands == ['first']
    assert len(tracked_leases) == 1


@pytest.mark.parametrize(('statuses', 'last_result', 'expected'), [
    ('manual-delete', 'pending', IsolateUnavailableError),
    ('wrong-command', 'pending', IsolateUnavailableError),
    ('wrong-isolate', 'pending', IsolateUnavailableError),
    ('cancelled', 'cancelled', None),
    ('completed', 'completed', None),
    ('completed', 'unavailable', IsolateUnavailableError),
    ('completed', 'pending', ProtocolError),
    ('cancelled', 'unavailable', IsolateUnavailableError),
    ('late-cancelled', 'cancelled', None),
])
def test_final_poll_preserves_terminal_commands_and_requires_addressed_expiry_evidence(statuses, last_result, expected, configured, api_stub):
    configured.settings.retry_attempts = 1
    polls = []
    with configured.scope as isolate:
        def poll(request):
            polls.append(json.loads(request.content)['ids'])
            if len(polls) == 1:
                loss_type = IsolateLeaseExpiredError if statuses == 'completed' else IsolateLostError
                isolate._lease.fail(loss_type('The isolate lease ended.'))
            if len(polls) < (2 if statuses == 'late-cancelled' else 3) or last_result == 'pending':
                return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'cancel_requested', 'result': None}])
            if last_result == 'unavailable':
                return httpx.Response(503)
            return result(api_stub, last_result, returncode=None if last_result == 'cancelled' else 0, stdout='saved diagnostics')

        api_stub.routes['POST', '/v1/commands/results'] = poll
        terminal = {'completed': 'completed', 'cancelled': 'cancelled', 'late-cancelled': 'cancelled'}.get(statuses, 'cancel_requested')
        if terminal == 'cancelled':
            api_stub.routes['GET', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
            'id': str(uuid4()) if statuses == 'wrong-command' else api_stub.command_id,
            'isolate_id': str(uuid4()) if statuses == 'wrong-isolate' else api_stub.isolate_id,
            'status': terminal, 'cancel_reason': 'isolate_deleted' if statuses == 'manual-delete' else 'isolate_expired',
        }])
        if expected is None:
            output = isolate.run('work')
            assert output.status == last_result
            assert output.stdout == 'saved diagnostics'
            if terminal == 'cancelled':
                with pytest.raises(IsolateLeaseExpiredError):
                    isolate.run('next')
        else:
            with pytest.raises(expected) as caught:
                isolate.run('work')
            assert type(caught.value) is expected
    assert polls == [[api_stub.command_id]] * (3 if statuses in ('cancelled', 'completed') else 2)
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1
    assert sum(r.url.path == '/v1/commands/cancel' for r in api_stub.requests) == (1 if statuses in ('manual-delete', 'wrong-command', 'wrong-isolate') else 0)


@pytest.mark.parametrize(('terminal', 'diagnose'), [(False, False), (True, False), (True, True)])
def test_local_cancellation_deadline_keeps_a_final_result_lookup(terminal, diagnose, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.cancellation_timeout = 0.04
    token = SimpleToken()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polls = []
    cancellations = []
    pending = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancel_requested', 'cancel_reason': 'user'}

    def poll(request):
        polls.append(request.content)
        if len(polls) == 1:
            token.cancel()
            assert tracked_leases[0].pending.changed.wait(2)
        elif diagnose and len(polls) == 2:
            return httpx.Response(503)
        elif terminal:
            return result(api_stub, 'isolate_failed', error='cancellation_unconfirmed', stderr='remote diagnostics', returncode=None)
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'cancel_requested', 'result': None}])

    def cancel(_request):
        cancellations.append(True)
        if diagnose and len(cancellations) > 1:
            return httpx.Response(503)
        return httpx.Response(202, json=[pending])

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503) if diagnose else httpx.Response(200, json=[pending])
    if diagnose:
        api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='cancellation_unconfirmed'))
    if terminal:
        output = configured.run('work', state=b'state', token=token, infrastructure_retries=1)
        assert output.status == 'isolate_failed'
        assert output.stderr == 'remote diagnostics'
    else:
        with pytest.raises(CancellationTimeoutError):
            configured.run('work', state=b'state', token=token, infrastructure_retries=1)
    assert len(polls) == (3 if diagnose else 2)
    assert len(set(polls)) == 1
    assert len(tracked_leases) == 1
    assert len(cancellations) == (1 if terminal and not diagnose else 2)


@pytest.mark.parametrize(('diagnosis', 'get_count'), [
    ('live', 1), ('unconfirmed', 1), ('host-loss', 1), ('host-loss-between-renewals', 1), ('ttl', 3), ('ttl-then-host-loss', 3),
    ('ttl-terminal-body', 3), ('ttl-terminal-status', 3), ('ttl-running', 3),
])
def test_late_renewal_failure_is_checked_before_abandoning_an_accepted_command(diagnosis, get_count, configured, api_stub, tracked_leases):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60 if diagnosis == 'host-loss-between-renewals' else 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    first_command, replacement_command = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    expiry = diagnosis.startswith('ttl')
    expires_at = PAST_EXPIRY if expiry else LIVE_EXPIRY
    host_lost = diagnosis in ('host-loss', 'host-loss-between-renewals')
    checking_status = threading.Event()
    allocations = []
    polls = []
    renewals = []
    inspections = []
    result_available = threading.Event()

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        api_stub.command_id = replacement_command if allocations else first_command
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=LIVE_EXPIRY if len(allocations) > 1 else expires_at))

    def poll(request):
        polls.extend(json.loads(request.content)['ids'])
        if api_stub.command_id == replacement_command:
            return result(api_stub, stdout='fresh output')
        if host_lost and len(polls) > 1:
            return result(api_stub, 'isolate_failed', error='agent_lease_expired', stderr='saved output', returncode=None)
        if diagnosis == 'ttl-terminal-body' and result_available.is_set():
            return result(api_stub, stdout='saved after verification')
        return httpx.Response(503)

    def statuses(_request):
        if diagnosis == 'ttl-terminal-status' and result_available.is_set():
            return httpx.Response(200, json=[{'id': first_command, 'isolate_id': first_id, 'status': 'completed'}])
        if diagnosis not in ('live', 'host-loss-between-renewals'):
            checking_status.set()
            assert tracked_leases[0].stop.wait(2)
        return httpx.Response(200, json=[{'id': first_command, 'isolate_id': first_id, 'status': 'queued' if diagnosis == 'ttl' else 'running'}])

    def renew(_request):
        if checking_status.is_set():
            renewals.append(True)
            if expiry and len(renewals) > 1:
                return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub, expires_at=expires_at))

    def inspect(_request):
        inspections.append(True)
        if len(inspections) == 3:
            result_available.set()
        if host_lost or (diagnosis == 'ttl-then-host-loss' and len(inspections) == 3):
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expires_at))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    if diagnosis in ('live', 'unconfirmed'):
        with pytest.raises(ServerUnavailableError):
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert polls == [first_command]
    elif host_lost:
        output = configured.run('work', state=b'state', infrastructure_retries=1)
        assert output.status == 'isolate_failed'
        assert output.stderr == 'saved output'
        assert polls == [first_command, first_command]
    elif diagnosis in ('ttl', 'ttl-then-host-loss', 'ttl-terminal-status', 'ttl-running'):
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        if diagnosis == 'ttl-then-host-loss':
            assert type(caught.value.__cause__) is IsolateLostError
            assert polls == [first_command, first_command]
        else:
            assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
            assert polls == [first_command] * (4 if diagnosis == 'ttl-terminal-status' else 3)
    else:
        assert configured.run('work', state=b'state', infrastructure_retries=1).stdout == 'saved after verification'
        assert polls == [first_command, first_command]
    assert allocations == [first_id]
    assert sum((r.method, r.url.path) == ('GET', path) for r in api_stub.requests) == get_count


@pytest.mark.parametrize('final_state', ['unavailable', 'cancellation-after-start', 'cancellation-without-start-report', 'queued'])
def test_expiry_does_not_replay_an_accepted_command_when_final_outcome_is_unavailable(final_state, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.03
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    expiry = '2026-12-08T12:01:00Z'
    expired_date = 'Tue, 08 Dec 2026 12:01:01 GMT'
    allocations, executions = [], []
    first_poll, deleting, before_expiry = (threading.Event() for _ in range(3))

    def allocate(_request):
        api_stub.isolate_id = next(identifiers)
        api_stub.command_id = str(uuid4())
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, expires_at=expiry if api_stub.isolate_id == first else LIVE_EXPIRY,
        ))

    def poll(_request):
        if api_stub.isolate_id == replacement:
            executions.append(replacement)
            return result(api_stub)
        if not first_poll.is_set() or (deleting.is_set() and final_state == 'queued'):
            first_poll.set()
            return httpx.Response(200, json=[{'id': api_stub.command_id, 'isolate_id': first, 'status': 'queued', 'result': None}])
        if not before_expiry.is_set():
            if final_state != 'queued':
                executions.append(first)
            before_expiry.set()
        assert tracked_leases[0].stop.wait(3)
        return httpx.Response(503)

    def renew(_request):
        assert before_expiry.wait(3)
        return httpx.Response(409, headers={'Date': expired_date}, json={'detail': 'Isolate is no longer renewable'})

    def statuses(_request):
        if not final_state.startswith('cancellation'):
            return httpx.Response(503)
        return httpx.Response(200, json=[{
            'id': api_stub.command_id, 'isolate_id': first, 'status': 'cancel_requested', 'cancel_reason': 'isolate_expired',
            'started_at': '2026-12-08T12:00:50Z' if final_state == 'cancellation-after-start' else None,
        }])

    def delete(_request):
        deleting.set()
        if final_state == 'queued':
            return httpx.Response(503)
        return httpx.Response(202, headers={'Date': expired_date}, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    path = f'/v1/isolates/{first}'
    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'{path}/renew'): renew,
        ('GET', path): lambda _: httpx.Response(200, headers={'Date': expired_date}, json=isolate_payload(api_stub, expires_at=expiry)),
        ('DELETE', path): delete,
        ('POST', '/v1/commands/results'): poll,
        ('POST', '/v1/commands/statuses'): statuses,
        ('POST', '/v1/commands/cancel'): lambda _: httpx.Response(503),
    })
    with pytest.raises(IsolateUnavailableError) as caught:
        configured.run('change state', state=b'state', infrastructure_retries=1)
    assert type(caught.value) is IsolateUnavailableError
    assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert allocations == [first]
    assert executions == ([] if final_state == 'queued' else [first])


@pytest.mark.parametrize(('terminal', 'cancel_reason', 'transient'), [
    ('isolate_failed', None, 1), ('cancelled', 'isolate_expired', 1), ('completed', None, 1),
    ('isolate_failed', None, 2),
])
def test_terminal_idempotency_receipt_keeps_the_original_result_transport_budget(terminal, cancel_reason, transient, configured, api_stub):
    configured.settings.retry_attempts = 2
    configured.settings.renew_interval = 60
    path = f'/v1/isolates/{api_stub.isolate_id}/commands'
    receipt = {
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': terminal,
        'queued_deadline': LIVE_EXPIRY, 'cancel_reason': cancel_reason,
    }
    submissions, reads = [], []

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        if len(submissions) == 1:
            raise httpx.ReadTimeout('The original command acknowledgement was lost.', request=request)
        return httpx.Response(202, json=receipt)

    def poll(request):
        reads.append(json.loads(request.content)['ids'])
        if len(reads) <= transient:
            return httpx.Response(503)
        if terminal == 'completed':
            return result(api_stub, stdout='stored result')
        return result(api_stub, terminal, returncode=None, stdout='', stderr='stored result', error=cancel_reason or 'agent_lease_expired')

    api_stub.routes.update({
        ('POST', path): submit,
        ('POST', '/v1/commands/results'): poll,
        ('POST', '/v1/commands/statuses'): lambda _: httpx.Response(200, json=[receipt]),
    })
    if transient == 2:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
    else:
        output = configured.run('work', state=b'state', infrastructure_retries=1)
        assert output.status == terminal
        assert (output.stdout or output.stderr) == 'stored result'
    assert reads == [[api_stub.command_id]] * 2
    assert len(submissions) == 2
    assert submissions[0] == submissions[1]
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize(('responses', 'expected_reads'), [
    ((503, 503, 503, 200), (503, 503, 503)),
    ((404, 503, 200), (404, 503, 200)),
    ((503, 404, 503, 200), (503, 404, 503)),
])
def test_known_terminal_result_read_uses_the_remaining_retry_budget_after_lease_loss(responses, expected_reads, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 2
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expiry = '2026-12-08T12:01:00Z'
    expired_date = 'Tue, 08 Dec 2026 12:01:01 GMT'
    first_read = threading.Event()
    statuses = iter(responses)
    reads = []
    receipt = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed'}

    def renew(_):
        assert first_read.wait(2)
        return httpx.Response(409, headers={'Date': expired_date}, json={'detail': 'Isolate is no longer renewable'})

    def poll(request):
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        first_read.set()
        assert tracked_leases[0].stop.wait(2)
        status = next(statuses)
        reads.append(status)
        return result(api_stub, stdout='stored result') if status == 200 else httpx.Response(status)

    api_stub.routes.update({
        ('POST', '/v1/isolates'): lambda _: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry)),
        ('POST', f'{path}/commands'): lambda _: httpx.Response(202, json=receipt),
        ('POST', f'{path}/renew'): renew,
        ('GET', path): lambda _: httpx.Response(200, headers={'Date': expired_date}, json=isolate_payload(api_stub, expires_at=expiry)),
        ('POST', '/v1/commands/results'): poll,
    })
    if expected_reads[-1] == 200:
        assert configured.run('work', state=b'state', infrastructure_retries=1).stdout == 'stored result'
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert reads == list(expected_reads)
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize(('late_status', 'retry_attempts'), [
    ('completed', 1), ('cancelled', 1), ('still-cancelling', 1), ('unavailable', 1),
    ('completed', 2), ('cancelled', 2),
])
def test_result_committed_between_final_result_and_status_reads(late_status, retry_attempts, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = retry_attempts
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expiry = '2026-12-08T12:01:00Z'
    latest_date = 'Tue, 08 Dec 2026 12:01:01 GMT'
    polling = threading.Event()
    reads = []
    state = 'running'

    def renew(_request):
        assert polling.wait(2)
        return httpx.Response(409, headers={'Date': latest_date}, json={'detail': 'Isolate is no longer renewable'})

    def delete(_request):
        nonlocal state
        state = 'cancel_requested'
        return httpx.Response(202, headers={'Date': latest_date}, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    def poll(request):
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        reads.append(('result', state))
        if retry_attempts > 1 and state == late_status and reads.count(('result', state)) == 1:
            return httpx.Response(503)
        if state == 'running' and not polling.is_set():
            polling.set()
            assert tracked_leases[0].stop.wait(2)
        elif state == 'completed':
            if late_status == 'unavailable':
                return httpx.Response(503)
            return result(api_stub, stdout='saved completed result')
        elif state == 'cancelled':
            return result(api_stub, 'cancelled', returncode=None, stderr='saved cancellation', error='isolate_deleted')
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': state, 'result': None}])

    def statuses(request):
        nonlocal state
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        if state == 'cancel_requested' and late_status != 'still-cancelling':
            state = 'completed' if late_status == 'unavailable' else late_status
        reads.append(('status', state))
        return httpx.Response(200, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': state,
            'started_at': '2026-12-08T12:00:50Z', 'cancel_reason': None if state == 'running' else 'isolate_deleted',
        }])

    api_stub.routes.update({
        ('POST', '/v1/isolates'): lambda _: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry)),
        ('POST', f'{path}/renew'): renew,
        ('GET', path): lambda _: httpx.Response(200, headers={'Date': latest_date}, json=isolate_payload(api_stub, expires_at=expiry)),
        ('DELETE', path): delete,
        ('POST', '/v1/commands/results'): poll,
        ('POST', '/v1/commands/statuses'): statuses,
    })
    if late_status in ('still-cancelling', 'unavailable'):
        with pytest.raises(IsolateUnavailableError):
            configured.run('change state', state=b'state', infrastructure_retries=1)
    else:
        output = configured.run('change state', state=b'state', infrastructure_retries=1)
        assert output.status == late_status
        assert reads.count(('result', late_status)) == retry_attempts
        if late_status == 'completed':
            assert output.stdout == 'saved completed result'
        else:
            assert output.stderr == 'saved cancellation'
    assert ('result', 'cancel_requested') in reads
    assert ('status', 'completed' if late_status == 'unavailable' else state) in reads
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize('last_server_time', ['12:00:56', '12:00:59', '12:01:01'])
def test_a_queued_command_is_not_replayed_if_server_time_disagrees(last_server_time, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    old, replacement = api_stub.isolate_id, str(uuid4())
    ids = iter([old, replacement])
    expiry = '2026-12-08T12:01:00Z'
    expired_date = 'Tue, 08 Dec 2026 12:01:01 GMT'
    later_date = f'Tue, 08 Dec 2026 {last_server_time} GMT'
    allocations, effects, inspections = [], [], []
    polling = threading.Event()
    clock_rolled_back = False

    def create(_):
        api_stub.isolate_id = next(ids)
        api_stub.command_id = str(uuid4())
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == old:
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
        assert clock_rolled_back
        effects.append(old)  # Scheduler dispatched the original queued command under the now-live lease.
        return httpx.Response(202, json=isolate_payload(api_stub))

    def poll(_):
        if api_stub.isolate_id == replacement:
            effects.append(replacement)
            return result(api_stub, stdout='second effect')
        polling.set()
        assert tracked_leases[0].stop.wait(3)
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'queued', 'result': None}])

    def renew(_):
        assert polling.wait(3)
        return httpx.Response(409, headers={'Date': expired_date}, json={'detail': 'Isolate is no longer renewable'})

    def inspect(_):
        now = later_date if clock_rolled_back else expired_date
        inspections.append(now)
        return httpx.Response(200, headers={'Date': now}, json=isolate_payload(api_stub, expires_at=expiry))

    def delete(request):
        nonlocal clock_rolled_back
        clock_rolled_back = True
        raise httpx.ConnectTimeout('The retirement request was never sent.', request=request)

    path = f'/v1/isolates/{old}'
    api_stub.routes.update({
        ('POST', '/v1/isolates'): create,
        ('POST', f'{path}/renew'): renew,
        ('GET', path): inspect,
        ('DELETE', path): delete,
        ('POST', '/v1/commands/results'): poll,
        ('POST', '/v1/commands/statuses'): lambda _: httpx.Response(200, json=[{
            'id': api_stub.command_id, 'isolate_id': old, 'status': 'queued', 'started_at': None,
        }]),
        ('POST', '/v1/commands/cancel'): lambda _: httpx.Response(503),
    })
    with pytest.raises(MutacompError) as caught:
        configured.run('change state', state=b'state', infrastructure_retries=1)
    assert not isinstance(caught.value, InfrastructureError)
    assert inspections[0] == expired_date
    assert inspections[-1] == later_date
    assert allocations == [old], (allocations, effects)


@pytest.mark.parametrize(('source', 'state'), [
    (source, state)
    for source in ('timer', 'delayed-renewal-acknowledgement')
    for state in ('host-lost', 'unknown', 'expired', 'renewed', 'renewal-commits-during-probe')
] + [
    ('read-only-observation', 'renewal-commits-during-probe'),
    ('expired-renewal-acknowledgement', 'renewal-commits-during-probe'),
    ('timer', 'renewal-answer-lost'), ('timer', 'renewal-outcome-unavailable'), ('timer', 'clock-moved-back'),
    ('timer', 'renewal-answer-lost-host-failure'),
    ('timer', 'same-expiry-clock-moved-back'), ('timer', 'verify-ack-expired'),
    ('timer', 'external-delete'), ('timer', 'earlier-expiry-without-date'),
    ('timer', 'changed-expiry-unverified'), ('timer', 'changed-expiry-confirmed'), ('timer', 'changed-expiry-denied'),
])
def test_local_expiry_rechecks_the_original_isolate_before_replaying_an_accepted_command(state, source, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60 if source == 'read-only-observation' else 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocations = []
    original_schedule = _Lease._schedule_renewal
    polling = threading.Event()
    verifying = threading.Event()
    expiry = '2026-12-08T12:00:20.250Z' if source == 'timer' else '2026-12-08T12:00:30.250Z'
    new_expiry = '2026-12-08T12:01:00Z'
    clock = threading.local()
    timer_paused = threading.Event()
    timer_paused.set()
    perf_counter = isolate_module.time.perf_counter

    def paced_perf_counter():
        if source == 'timer' and timer_paused.is_set():
            return perf_counter() - 10
        return perf_counter() + getattr(clock, 'delay', 0)

    def schedule(lease, reply, payload):
        # Delay processing a captured renewal acknowledgement until after its lease would expire.
        clock.delay = 11 if source == 'delayed-renewal-acknowledgement' and payload.get('expires_at') == expiry else 0
        try:
            original_schedule(lease, reply, payload)
        finally:
            clock.delay = 0
        if lease.isolate_id == first_id and source == 'timer':
            lease.renew_at = lease.deadline + 1

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id and source in ('timer', 'read-only-observation'):
            headers = {'Date': SERVER_DATE} if source == 'timer' else {}
            return httpx.Response(202, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def poll(_request):
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='fresh output')
        polling.set()
        if source == 'timer':
            timer_paused.clear()
        if source != 'read-only-observation':
            assert tracked_leases[0].stop.wait(2)
        return httpx.Response(503)

    def renew(request):
        if threading.current_thread() is not tracked_leases[0].thread:
            verifying.set()
            if state == 'renewal-commits-during-probe':
                return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=new_expiry))
            if state in ('renewal-answer-lost', 'renewal-outcome-unavailable', 'renewal-answer-lost-host-failure'):
                raise httpx.ReadTimeout('The renewal response was lost.', request=request)
            if state == 'clock-moved-back':
                return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:05 GMT'}, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:16Z'))
            if state == 'verify-ack-expired':
                return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:32 GMT'}, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:31.250Z'))
            return httpx.Response(403 if state == 'changed-expiry-denied' else 409, json={'detail': 'Isolate is no longer renewable'})
        if polling.is_set():
            date = 'Tue, 08 Dec 2026 12:00:31 GMT' if source == 'expired-renewal-acknowledgement' else SERVER_DATE
            return httpx.Response(200, headers={'Date': date}, json=isolate_payload(api_stub, expires_at=expiry))
        return httpx.Response(200, json=isolate_payload(api_stub))

    def inspect(_request):
        if state == 'host-lost' or (state == 'renewal-answer-lost-host-failure' and verifying.is_set()):
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        if state == 'external-delete':
            return httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
        if state == 'earlier-expiry-without-date':
            return httpx.Response(200, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:18.250Z'))
        if state == 'renewed' or (state == 'renewal-answer-lost' and verifying.is_set()):
            return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'}, json=isolate_payload(api_stub, expires_at=new_expiry))
        if state == 'unknown' or (state in ('renewal-outcome-unavailable', 'changed-expiry-unverified') and verifying.is_set()):
            return httpx.Response(503)
        observed_at = '12:00:14' if state == 'same-expiry-clock-moved-back' else '12:00:31'
        observed_expiry = expiry
        if state.startswith('changed-expiry-'):
            observed_at, observed_expiry = '12:01:01', new_expiry
        return httpx.Response(200, headers={'Date': f'Tue, 08 Dec 2026 {observed_at} GMT'}, json=isolate_payload(api_stub, expires_at=observed_expiry))

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter))
    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    if state == 'unknown':
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))
    if state.startswith('changed-expiry-'):
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202)
    expected = PermissionDeniedError if state == 'changed-expiry-denied' else IsolateUnavailableError
    with pytest.raises(expected) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    if state in ('host-lost', 'renewal-answer-lost-host-failure', 'external-delete'):
        assert type(caught.value) is IsolateUnavailableError
        assert type(caught.value.__cause__) is IsolateLostError
    elif state in ('unknown', 'expired', 'changed-expiry-confirmed'):
        assert type(caught.value) is IsolateUnavailableError
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    else:
        assert not isinstance(caught.value, InfrastructureError)
        assert tracked_leases[0].loss is None
    if state.startswith('changed-expiry-'):
        assert verifying.is_set()
    assert allocations == [first_id]
    second_read = state in (
        'expired', 'unknown', 'renewal-answer-lost', 'renewal-outcome-unavailable', 'renewal-answer-lost-host-failure', 'changed-expiry-unverified',
    ) or source == 'read-only-observation'
    expected_reads = 3 if state == 'changed-expiry-confirmed' else 2 if second_read else 1
    assert sum((r.method, r.url.path) == ('GET', path) for r in api_stub.requests) == expected_reads


@pytest.mark.parametrize(('entrypoint', 'receipt', 'terminal'), [
    *[(entrypoint, receipt, None) for entrypoint in ('run', 'chain', 'pool', 'reuse-pool') for receipt in ('no-reason', 'host-loss', 'host-loss-after-delete')],
    *[(entrypoint, receipt, 'result') for entrypoint in ('run', 'reuse-pool') for receipt in ('no-reason', 'host-loss', 'host-loss-after-delete')],
    ('run', 'no-reason', 'status'), ('reuse-pool', 'no-reason', 'status'),
    ('run', 'no-reason', 'detail-only'), ('reuse-pool', 'no-reason', 'detail-only'),
    ('run', 'no-reason', 'local-cancel'), ('run', 'no-reason', 'expiry-cancel'),
    *[(entrypoint, 'no-reason', terminal) for entrypoint in ('run', 'reuse-pool') for terminal in ('pending-own-cancel', 'pending-own-cancel-batch')],
    *[(entrypoint, 'no-reason', terminal) for entrypoint in ('run', 'reuse-pool') for terminal in ('started-cancel', 'dispatched-cancel')],
    ('run', 'no-reason', 'pending-external-cancel'), ('reuse-pool', 'no-reason', 'pending-external-cancel'),
    ('run', 'no-reason', 'cancel-with-output'), ('run', 'no-reason', 'external-cancel'), ('run', 'no-reason', 'unknown-dispatch'),
    ('run', 'no-reason', 'wrong-command-detail'),
    ('run', 'no-reason', 'read-denied'), ('run', 'no-reason', 'large-result'), ('run', 'no-reason', 'malformed-result'),
    ('run', 'live-lease-after-delete', None), ('run', 'invalid-expiry-in-receipt', None),
    *[(entrypoint, receipt, None) for entrypoint in ('run', 'reuse-pool') for receipt in ('live-lease-in-delete', 'cached-date-in-delete', 'second-cleanup-probe')],
    ('run', 'stalled-date-in-delete', None),
])
def test_an_unreadable_accepted_command_rechecks_inferred_expiry_during_cleanup(entrypoint, receipt, terminal, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocations = []
    after_delete = []
    deleting = threading.Event()
    original_schedule = _Lease._schedule_renewal
    is_cancelled = isinstance(terminal, str) and ('cancel' in terminal or terminal in ('unknown-dispatch', 'wrong-command-detail'))
    is_pending = isinstance(terminal, str) and terminal.startswith('pending-')
    synthetic = terminal in ('local-cancel', 'external-cancel', 'dispatched-cancel', 'unknown-dispatch', 'wrong-command-detail')
    expiry = '2026-12-08T12:00:21.350Z'
    if receipt == 'cached-date-in-delete' or terminal in ('external-cancel', 'pending-external-cancel'):
        expiry = '2026-12-08T12:00:21.250Z'
    if receipt == 'stalled-date-in-delete':
        expiry = '2026-12-08T12:00:22.250Z'

    def schedule(lease, reply, payload):
        original_schedule(lease, reply, payload)
        if lease.isolate_id == first_id:
            lease.renew_at = lease.deadline + 1

    def allocate(_request):
        api_stub.isolate_id = next_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id:
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def poll(request):
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        if api_stub.isolate_id == next_id:
            return result(api_stub, stdout='new isolate')
        assert tracked_leases[0].stop.wait(4)
        if deleting.is_set():
            if terminal == 'result':
                return result(api_stub, stdout='original result')
            if is_cancelled and not is_pending:
                return result(api_stub, 'cancelled', stdout=None if synthetic else 'original result', stderr=None, returncode=None)
            if terminal in ('read-denied', 'large-result'):
                return httpx.Response(403 if terminal == 'read-denied' else 422)
            if terminal == 'malformed-result':
                return httpx.Response(200, content=b'invalid result')
        return httpx.Response(503)

    def status(request):
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        if not deleting.is_set() or terminal in (None, 'detail-only', 'read-denied', 'malformed-result'):
            return httpx.Response(503)
        reason = ('isolate_expired' if terminal == 'expiry-cancel' else 'isolate_deleted') if is_cancelled else None
        outcome = 'cancel_requested' if is_pending else 'cancelled' if reason else 'completed'
        headers = {'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'} if terminal == 'external-cancel' else {}
        return httpx.Response(200, headers=headers, json=[{
            'id': api_stub.command_id, 'isolate_id': first_id, 'status': outcome, 'cancel_reason': reason,
            'started_at': '2026-12-08T12:00:20.150Z' if terminal == 'started-cancel' else None,
            'finished_at': '2026-12-08T12:00:20.800Z' if terminal == 'external-cancel' else None,
        }])

    def inspect(_request):
        if deleting.is_set():
            after_delete.append(True)
            if receipt == 'host-loss-after-delete' or (receipt == 'second-cleanup-probe' and len(after_delete) > 1):
                return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
            if receipt == 'live-lease-after-delete':
                return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
        return httpx.Response(503)

    def delete(_request):
        deleting.set()
        if receipt.endswith('after-delete') or receipt == 'second-cleanup-probe':
            return httpx.Response(504)
        receipt_expiries = {
            'live-lease-in-delete': LIVE_EXPIRY,
            'invalid-expiry-in-receipt': 'invalid timestamp',
            'cached-date-in-delete': expiry,
            'stalled-date-in-delete': expiry,
        }
        if receipt in receipt_expiries:
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'destroying', expires_at=receipt_expiries[receipt]))
        reason = 'agent_lease_expired' if receipt == 'host-loss' else None
        return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', expires_at=expiry, error=reason))

    def command_details(_request):
        if not deleting.is_set() or terminal in ('unknown-dispatch', 'pending-own-cancel-batch') or (not is_cancelled and terminal != 'detail-only'):
            return httpx.Response(503)
        headers = {'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'} if terminal == 'pending-external-cancel' else {}
        cancellation = '2026-12-08T12:00:20.800Z' if terminal == 'pending-external-cancel' else None
        if terminal == 'detail-only':
            return httpx.Response(200, json={'id': api_stub.command_id, 'isolate_id': first_id, 'status': 'completed'})
        return httpx.Response(200, headers=headers, json={
            'id': str(uuid4()) if terminal == 'wrong-command-detail' else api_stub.command_id,
            'isolate_id': first_id, 'status': 'cancel_requested' if is_pending else 'cancelled',
            'cancel_reason': 'isolate_deleted', 'cancel_requested_at': cancellation,
            'dispatched_at': '2026-12-08T12:00:20.150Z' if is_pending or terminal == 'dispatched-cancel' else None,
            'started_at': '2026-12-08T12:00:20.150Z' if terminal == 'started-cancel' else None,
        })

    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = status
    api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = command_details
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    returns_result = terminal == 'result' or (is_cancelled and not is_pending)
    expected_stdout = None if synthetic else 'original result'
    expected = {'read-denied': PermissionDeniedError, 'large-result': APIError, 'malformed-result': ProtocolError}.get(terminal, IsolateUnavailableError)
    if receipt == 'live-lease-after-delete' or (receipt == 'second-cleanup-probe' and entrypoint != 'reuse-pool'):
        expected = ServerUnavailableError
    if entrypoint in ('pool', 'reuse-pool'):
        pool = configured.pool(size=1, reuse=entrypoint == 'reuse-pool', state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('only once')
        finally:
            if receipt == 'second-cleanup-probe' and entrypoint == 'reuse-pool':
                with pytest.raises(Exception, match=r'Failed to clean up pool isolates|The API is temporarily unavailable') as cleanup:
                    pool.kill()
                failure, = getattr(cleanup.value, 'exceptions', (cleanup.value,))
                assert isinstance(failure, ServerUnavailableError)
                assert failure.status_code == 504
            else:
                pool.kill()
        if returns_result:
            assert future.exception is None
            assert future.results[0].stdout == expected_stdout
        else:
            assert isinstance(future.exception, expected)
            assert not isinstance(future.exception, InfrastructureError)
    else:
        invoke = configured.chain if entrypoint == 'chain' else configured.run
        if returns_result:
            output = invoke('only once', state=b'state', infrastructure_retries=1)
            assert (output[0] if isinstance(output, list) else output).stdout == expected_stdout
        else:
            with pytest.raises(expected) as caught:
                invoke('only once', state=b'state', infrastructure_retries=1)
            assert not isinstance(caught.value, InfrastructureError)
    assert allocations == [first_id]
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands']
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == (2 if receipt == 'live-lease-after-delete' else 1)
    if receipt == 'second-cleanup-probe':
        assert after_delete == [True]


@pytest.mark.parametrize(('entrypoint', 'source'), [
    ('run', 'replayed-ack'), ('reuse-pool', 'replayed-ack'), ('run', 'local'), ('reuse-pool', 'local'), ('run', 'unsent-abort'),
    ('run', 'uncertain-abort'), ('run', 'earlier-external'), ('reuse-pool', 'earlier-external'),
    ('run', 'earlier-external-cached'),
])
def test_expired_acceptance_respects_a_confirmed_user_cancellation(entrypoint, source, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 2 if source == 'replayed-ack' else 1
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocated = []
    submitted_keys = []
    cancelling = threading.Event()
    deleting = threading.Event()
    receipt = {'id': api_stub.command_id, 'isolate_id': first_id, 'status': 'cancel_requested', 'cancel_reason': 'user', 'queued_deadline': LIVE_EXPIRY}
    original_schedule = _Lease._schedule_renewal
    expiry = '2026-12-08T12:00:21.250Z' if source.startswith('earlier-external') else '2026-12-08T12:00:20.350Z'
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def schedule(lease, reply, payload):
        original_schedule(lease, reply, payload)
        if lease.isolate_id == first_id:
            lease.renew_at = lease.deadline + 1

    def allocate(_request):
        api_stub.isolate_id = next_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id:
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        submitted_keys.append(request.headers['Idempotency-Key'])
        if source == 'replayed-ack':
            if len(submitted_keys) == 1:
                raise httpx.ReadError('The first acknowledgement was lost.', request=request)
            return httpx.Response(202, json=receipt)
        return httpx.Response(202, json={**receipt, 'status': 'queued', 'cancel_reason': None})

    def poll(_request):
        if api_stub.isolate_id == next_id:
            return result(api_stub, stdout='new attempt')
        timer_paused.clear()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(503)

    def cancel(request):
        cancelling.set()
        if source == 'unsent-abort':
            raise httpx.ConnectTimeout('The cancellation was never sent.', request=request)
        if source == 'uncertain-abort':
            raise httpx.ReadTimeout('The cancellation may have been sent.', request=request)
        return httpx.Response(202, json=[receipt])

    def status(_request):
        if source == 'uncertain-abort' and deleting.is_set():
            return httpx.Response(200, json=[{**receipt, 'isolate_id': first_id, 'status': 'queued', 'cancel_reason': None}])
        if source not in ('replayed-ack', 'uncertain-abort') and cancelling.is_set():
            return httpx.Response(200, json=[receipt])
        return httpx.Response(503)

    def detail(_request):
        if source.startswith('earlier-external') and deleting.is_set():
            date = SERVER_DATE if source.endswith('cached') else 'Tue, 08 Dec 2026 12:00:21 GMT'
            return httpx.Response(200, headers={'Date': date}, json={
                **receipt, 'cancel_requested_at': '2026-12-08T12:00:20.800Z',
            })
        return httpx.Response(503)

    def delete(_request):
        deleting.set()
        return httpx.Response(202 if source == 'replayed-ack' else 503)

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = status
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = detail
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub, expires_at=expiry),
    )
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
    api_stub.routes['DELETE', path] = delete
    if entrypoint == 'reuse-pool':
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('work')
        finally:
            pool.kill()
        assert type(future.exception) is IsolateUnavailableError
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert not isinstance(caught.value, InfrastructureError)
    assert allocated == [first_id]
    assert len(submitted_keys) == (2 if source == 'replayed-ack' else 1)
    assert len(set(submitted_keys)) == 1


@pytest.mark.parametrize('entrypoint', ['chain', 'reuse-pool'])
@pytest.mark.parametrize(('external', 'batch_available'), [(True, True), (True, False), (False, True), (False, False)])
def test_completed_command_preserves_its_prefix_even_if_retirement_may_have_canceled_it(entrypoint, external, batch_available, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.001
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    expiry = '2026-12-08T12:00:21.250Z'
    later = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    deleting = threading.Event()
    submitted = threading.Event()
    allocated = []
    terminal = {'id': api_stub.command_id, 'isolate_id': first_id, 'status': 'completed', 'cancel_reason': 'isolate_deleted'}
    original_delete_once = _Lease._delete_once

    def delete_once(lease):
        original_delete_once(lease)
        # Model the event order directly instead of encoding it in wall-clock margins.
        lease._delete_started_at = float('inf') if external else float('-inf')

    def allocate(_request):
        api_stub.isolate_id = next_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id:
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(_request):
        submitted.set()
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id,
            'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def renew(_request):
        assert submitted.wait(2)
        return httpx.Response(409, headers=later, json={'detail': 'Isolate is no longer renewable'})

    def inspect(_request):
        return httpx.Response(200, headers=later, json=isolate_payload(api_stub, expires_at=expiry))

    def poll(_request):
        if api_stub.isolate_id == next_id:
            return result(api_stub, stdout='new attempt')
        assert tracked_leases[0].stop.wait(3)
        return result(api_stub, stdout='original result') if deleting.is_set() else httpx.Response(503)

    def delete(_request):
        deleting.set()
        return httpx.Response(202, headers=later, json=isolate_payload(api_stub, 'destroying', expires_at=expiry))

    monkeypatch.setattr(_Lease, '_delete_once', delete_once)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{next_id}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, headers=later, json=[terminal]) if batch_available and deleting.is_set() else httpx.Response(503)
    api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _request: (
        httpx.Response(200, headers=later, json=terminal) if deleting.is_set() else httpx.Response(503)
    )
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    api_stub.routes['DELETE', path] = delete
    def invoke():
        if entrypoint == 'reuse-pool':
            pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
            try:
                future = pool.run(['first', 'next'])
            finally:
                pool.kill()
            if future.exception is not None:
                raise future.exception
            return future.results
        return configured.chain('first', 'next', state=b'state', infrastructure_retries=1)

    if external:
        outputs = invoke()
    else:
        with pytest.raises(IsolateChainInterruptedError) as caught:
            invoke()
        outputs = caught.value.results
    assert [step.stdout for step in outputs] == ['original result']
    assert allocated == [first_id]
    assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [f'{path}/commands']


@pytest.mark.parametrize(('state', 'entrypoint'), [
    ('failed', 'run'), ('destroying', 'run'), ('host-loss-at-delete', 'run'), ('host-loss-at-delete', 'reuse-pool'),
])
def test_late_pending_expiry_cannot_override_confirmed_host_loss(state, entrypoint, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    statuses_started = threading.Event()
    allocations = []

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def renew(_request):
        if statuses_started.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def statuses(_request):
        if not statuses_started.is_set():
            statuses_started.set()
            assert tracked_leases[0].stop.wait(2)
            assert type(tracked_leases[0].loss) is IsolateLostError
        return httpx.Response(200, json=[{
            'id': api_stub.command_id, 'isolate_id': first_id, 'status': 'cancel_requested', 'cancel_reason': 'isolate_expired',
        }])

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(
        api_stub, 'failed' if state == 'failed' else 'destroying', error='agent_lease_expired' if state == 'failed' else None,
    ))
    if state == 'host-loss-at-delete':
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired'))
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub) if api_stub.isolate_id == replacement_id else httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    if entrypoint == 'reuse-pool':
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run('work')
        finally:
            pool.kill()
        assert type(future.exception) is IsolateUnavailableError
        assert type(future.exception.__cause__) is IsolateLostError
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        expected = IsolateLeaseExpiredError if state == 'destroying' else IsolateLostError
        assert type(caught.value.__cause__) is expected
        assert type(tracked_leases[0].loss) is expected
    assert allocations == [first_id]


@pytest.mark.parametrize('entrypoint', ['run', 'snapshot'])
@pytest.mark.parametrize('host_lost', [False, True])
def test_retirement_can_confirm_host_loss_after_a_same_lease_rejection(entrypoint, host_lost, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    expiry = '2026-12-08T12:00:21.250Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    polling = threading.Event()
    allocations = []

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        expires_at = LIVE_EXPIRY if api_stub.isolate_id == replacement_id else expiry
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expires_at))

    def renew(_request):
        if polling.is_set():
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def poll(_request):
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='replacement output')
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(503)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(
        api_stub, 'destroying', expires_at=expiry, error='agent_lease_expired' if host_lost else None,
    ))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = poll

    if entrypoint == 'snapshot':
        expected = IsolateLostError if host_lost else IsolateLeaseExpiredError
        with configured.scope(state=b'state') as isolate, pytest.raises(IsolateLostError) as caught:
            isolate.read()
        assert type(caught.value) is expected
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        assert type(caught.value.__cause__) is (IsolateLostError if host_lost else IsolateLeaseExpiredError)
    assert allocations == [first_id]
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1


@pytest.mark.parametrize(('phase', 'late_state'), [('chain', 'lost'), ('prepare', 'lost'), ('chain', 'renewed')])
def test_inferred_expiry_rechecks_loss_before_replaying_a_completed_prefix(phase, late_state, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    if phase == 'prepare':
        configured.prepare = ['prefix']
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling_prefix = threading.Event()
    cleanup_started = threading.Event()

    def renew(_request):
        expiry = PAST_EXPIRY if polling_prefix.is_set() else LIVE_EXPIRY
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def poll(_request):
        polling_prefix.set()
        assert tracked_leases[0].stop.wait(2)
        return result(api_stub, stdout='prefix output')

    def inspect(_request):
        if late_state == 'renewed' and cleanup_started.is_set():
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
        return httpx.Response(503)

    def delete(_request):
        cleanup_started.set()
        if late_state == 'renewed':
            return httpx.Response(504)
        return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired'))

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    invoke = configured.chain if phase == 'chain' else configured.run
    commands = ('prefix', 'never submitted') if phase == 'chain' else ('never submitted',)
    expected = ServerUnavailableError if late_state == 'renewed' else IsolateChainInterruptedError
    with pytest.raises(expected) as caught:
        invoke(*commands, state=b'state', infrastructure_retries=1)
    assert [step.stdout for step in caught.value.results] == ['prefix output']
    assert type(caught.value.__cause__) is (_LeaseStateUnconfirmedError if late_state == 'renewed' else IsolateLostError)
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['prefix']
    assert len(tracked_leases) == 1


@pytest.mark.parametrize(('entrypoint', 'proof'), [
    *[(entrypoint, proof) for entrypoint in ('chain', 'run-after-prepare', 'prepare', 'pool', 'reuse-pool') for proof in ('no-loss', 'host-loss', 'external-cancel')],
    ('chain', 'local-cancel'), ('chain', 'external-before-local-cancel'),
    *[(entrypoint, proof) for entrypoint in ('chain', 'reuse-pool') for proof in ('recovered-cancel', 'host-after-failed-delete')],
    ('chain', 'recovered-without-cancel'), ('chain', 'host-after-empty-delete'), ('chain', 'no-loss-after-failed-delete'),
])
def test_exact_expiry_checks_the_complete_prefix_and_retirement_before_retry(entrypoint, proof, configured, api_stub):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    local_request = proof in ('local-cancel', 'external-before-local-cancel')
    recovers_status = proof in ('recovered-cancel', 'recovered-without-cancel')
    host_lost = proof in ('host-loss', 'host-after-failed-delete', 'host-after-empty-delete')
    external = proof in ('external-cancel', 'external-before-local-cancel', 'recovered-cancel')
    if local_request:
        configured.settings.poll_interval = 0.3
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    expires_at = '2026-12-08T12:01:20Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:01:21 GMT'}
    allocations, submissions, status_reads = [], [], []
    accepted = {}
    cancelling = threading.Event()
    deleting = threading.Event()
    commands = ['first', 'middle', 'work']
    if entrypoint == 'run-after-prepare':
        configured.prepare = commands[:-1]
    if entrypoint == 'prepare':
        configured.prepare = commands
    main = 'main' if entrypoint == 'prepare' else 'work'

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocations else first_id
        allocations.append(api_stub.isolate_id)
        expiry = expires_at if api_stub.isolate_id == first_id else LIVE_EXPIRY
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def submit(request):
        command = json.loads(request.content)['command']
        old = api_stub.isolate_id == first_id
        submissions.append((api_stub.isolate_id, command))
        if old and command == 'work':
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is not ready'})
        command_id = str(uuid4())
        accepted[command_id] = (api_stub.isolate_id, command)
        if old and command == 'first' and (recovers_status or local_request):
            api_stub.routes['GET', f'/v1/commands/{command_id}'] = details
        deadline = PAST_EXPIRY if old and command == 'first' and local_request else LIVE_EXPIRY
        return httpx.Response(202, json={'id': command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued', 'queued_deadline': deadline})

    def terminal_status(command_id):
        isolate_id, command = accepted[command_id]
        reason = 'user' if command == 'first' and (local_request or external) else None
        return {'id': command_id, 'isolate_id': isolate_id, 'status': 'completed', 'cancel_reason': reason}

    def status(request):
        command_id, = json.loads(request.content)['ids']
        _, command = accepted[command_id]
        status_reads.append(command)
        if recovers_status and command == 'first':
            return httpx.Response(503)
        return httpx.Response(200, json=[terminal_status(command_id)])

    def cancel(request):
        command_id, = json.loads(request.content)['ids']
        cancelling.set()
        return httpx.Response(202, json=[terminal_status(command_id)])

    def details(request):
        command_id = request.url.path.rsplit('/', 1)[-1]
        if proof == 'external-before-local-cancel' or (recovers_status and deleting.is_set()):
            cancelled_at = '2026-12-08T12:00:20.100Z' if external else None
            return httpx.Response(200, json={**terminal_status(command_id), 'cancel_requested_at': cancelled_at})
        return httpx.Response(503)

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        isolate_id, command = accepted[command_id]
        if isolate_id == first_id and command == 'first' and local_request:
            assert cancelling.wait(2)
        return result(SimpleNamespace(command_id=command_id), stdout=f'{command} on {isolate_id}')

    def inspect(_request):
        if deleting.is_set() and proof in ('host-after-failed-delete', 'host-after-empty-delete'):
            return httpx.Response(200, headers=headers, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expires_at))

    def delete(_request):
        deleting.set()
        if proof.endswith('failed-delete'):
            return httpx.Response(503)
        if proof == 'host-after-empty-delete':
            return httpx.Response(202)
        return httpx.Response(202, json=isolate_payload(
            api_stub, 'destroying', expires_at=expires_at, error='agent_lease_expired' if proof == 'host-loss' else None,
        ))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{replacement_id}/commands'] = submit
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = status
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel

    def invoke():
        if entrypoint == 'chain':
            return configured.chain(*commands, state=b'state', infrastructure_retries=1)[-1]
        if entrypoint.endswith('pool'):
            pool = configured.pool(size=1, reuse=entrypoint == 'reuse-pool', state=b'state', infrastructure_retries=1)
            try:
                future = pool.run(commands)
            finally:
                pool.kill()
            if future.exception is not None:
                raise future.exception
            return future.results[-1]
        return configured.run(main, state=b'state', infrastructure_retries=1)

    if host_lost or external or local_request:
        expected = PreparationCommandFailedError if entrypoint == 'prepare' else IsolateChainInterruptedError
        with pytest.raises(expected) as caught:
            invoke()
        error = caught.value.__cause__ if entrypoint == 'prepare' else caught.value
        assert isinstance(error, IsolateChainInterruptedError)
        assert type(error.__cause__) is (IsolateLostError if host_lost else IsolateLeaseExpiredError)
        assert [step.stdout for step in error.results] == [f'{command} on {first_id}' for command in commands[:-1]]
        assert allocations == [first_id]
        assert submissions == [(first_id, command) for command in commands]
    else:
        assert invoke().stdout == f'{main} on {replacement_id}'
        assert allocations == [first_id, replacement_id]
    if local_request:
        # The result can arrive before the cancellation acknowledgement has been processed.
        assert status_reads in ([], ['middle', 'first'])
    else:
        assert status_reads == (['middle', 'first', 'first'] if recovers_status else ['middle', 'first'])
    assert cancelling.is_set() is local_request
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1


@pytest.mark.parametrize(('entrypoint', 'host_lost'), [
    ('chain', False), ('chain', True), ('reuse-pool', False), ('reuse-pool', True), ('confirmed-expiry-chain', True),
])
def test_expiry_is_rechecked_between_steps_and_independent_pool_tasks(entrypoint, host_lost, configured, api_stub, tracked_leases, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    chain = entrypoint.endswith('chain')
    confirmed = entrypoint == 'confirmed-expiry-chain'
    expiry = '2026-12-08T12:00:20.250Z'
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    allocated = []
    submissions = []
    observations = []
    next_task = threading.Event()
    polling = threading.Event()
    first_saved = threading.Event()
    original_schedule = _Lease._schedule_renewal
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def schedule(lease, reply, payload):
        original_schedule(lease, reply, payload)
        if lease.isolate_id == first_id and not confirmed:
            lease.renew_at = lease.deadline + 1

    def allocate(_request):
        api_stub.isolate_id = replacement_id if allocated else first_id
        allocated.append(api_stub.isolate_id)
        if api_stub.isolate_id == first_id:
            headers = {} if confirmed else {'Date': SERVER_DATE}
            return httpx.Response(202, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        submissions.append(json.loads(request.content)['command'])
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if api_stub.isolate_id == replacement_id:
            return result(api_stub, stdout='fresh output')
        polling.set()
        timer_paused.clear()
        assert tracked_leases[0].stop.wait(2)
        first_saved.set()
        return result(api_stub, stdout='saved first step') if chain else httpx.Response(503)

    def renew(_request):
        if polling.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub, expires_at=expiry))

    def inspect(_request):
        lost = host_lost and ((chain and first_saved.is_set()) or next_task.is_set())
        observations.append('failed' if lost else 'ready')
        expires_at = expiry if confirmed else '2026-12-08T12:01:00Z'
        return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'}, json=isolate_payload(
            api_stub, observations[-1], expires_at=expires_at, error='agent_lease_expired' if lost else None,
        ))

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'/v1/isolates/{replacement_id}/commands'] = submit
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    if chain:
        with pytest.raises(IsolateChainInterruptedError if host_lost else IsolateUnavailableError) as caught:
            configured.chain('first', 'second', state=b'state', infrastructure_retries=1)
        assert not isinstance(caught.value, InfrastructureError)
        assert [step.stdout for step in caught.value.results] == ['saved first step']
        assert allocated == [first_id]
        assert submissions == ['first']
        assert observations == (['ready'] if confirmed else []) + (['failed'] if host_lost else ['ready', 'ready'])
    else:
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            first = pool.run('first')
            pool.queue.join()
            assert isinstance(first.exception, IsolateUnavailableError)
            assert not isinstance(first.exception, InfrastructureError)
            next_task.set()
            second = pool.run('second')
        finally:
            pool.kill()
        if host_lost:
            assert second.exception is None
            assert [step.stdout for step in second.results] == ['fresh output']
            assert allocated == [first_id, replacement_id]
            assert submissions == ['first', 'second']
        else:
            assert isinstance(second.exception, IsolateUnavailableError)
            assert allocated == [first_id]
            assert submissions == ['first']
        assert observations == (['ready', 'failed'] if host_lost else ['ready', 'ready', 'ready', 'ready'])


@pytest.mark.parametrize('loss_during_cleanup', [False, True])
@pytest.mark.parametrize('later_outcome', ['unknown', 'terminal', 'cancellation-timeout', 'terminal-server-limit', 'terminal-client-limit', 'terminal-cancel-limit'])
def test_chain_preserves_prefix_when_loss_can_only_be_confirmed_during_cleanup(loss_during_cleanup, later_outcome, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.cancellation_timeout = 0.04
    configured.settings.max_response_bytes = 1024
    first_id, second_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'
    destroying = threading.Event()
    token = SimpleToken()
    polls = []

    def submit(request):
        command = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': first_id if command == 'first' else second_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        polls.append(command_id)
        if command_id == first_id:
            return result(api_stub, stdout='completed first step')
        if later_outcome in ('terminal-server-limit', 'terminal-cancel-limit'):
            return httpx.Response(422, json={'detail': 'Result batch exceeds response size limit'})
        if later_outcome == 'terminal-client-limit':
            return result(SimpleNamespace(command_id=second_id), stdout='out' * 1024)
        if later_outcome == 'cancellation-timeout':
            if len(polls) == 2:
                token.cancel()
                assert tracked_leases[0].pending.changed.wait(2)
            return httpx.Response(200, json=[{'id': second_id, 'status': 'cancel_requested', 'result': None}])
        return httpx.Response(503)

    def delete(_request):
        destroying.set()
        return httpx.Response(504 if loss_during_cleanup else 202)

    def inspect(_request):
        if destroying.is_set() and loss_during_cleanup:
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(503)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    terminal = {'id': second_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None}
    cancellation = {**terminal, 'status': 'cancel_requested', 'cancel_reason': 'user'}

    def statuses(_request):
        terminal_in_statuses = later_outcome.startswith('terminal') and later_outcome != 'terminal-cancel-limit'
        return httpx.Response(200, json=[terminal]) if terminal_in_statuses else httpx.Response(503)

    def cancel(_request):
        confirmation = {'cancellation-timeout': cancellation, 'terminal-cancel-limit': terminal}.get(later_outcome)
        return httpx.Response(202, json=[confirmation]) if confirmation is not None else httpx.Response(503)

    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    expected = {
        'cancellation-timeout': CancellationTimeoutError, 'terminal-server-limit': APIError, 'terminal-client-limit': ProtocolError, 'terminal-cancel-limit': APIError,
    }.get(later_outcome, ServerUnavailableError)
    with pytest.raises(expected) as caught:
        configured.chain('first', 'second', state=b'state', token=token, infrastructure_retries=1)
    assert type(caught.value) is expected
    if isinstance(caught.value, APIError):
        assert caught.value.status_code == (422 if later_outcome in ('terminal-server-limit', 'terminal-cancel-limit') else 503)
    assert [step.stdout for step in caught.value.results] == ['completed first step']
    assert polls == [first_id] + [second_id] * (2 if later_outcome in ('terminal', 'cancellation-timeout') else 1)
    assert isinstance(tracked_leases[0].loss, IsolateLostError) is loss_during_cleanup
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('phase', ['chain', 'prepare'])
def test_delete_permission_error_keeps_the_prefix_of_the_command_it_interrupts(phase, configured, api_stub):
    if phase == 'prepare':
        configured.prepare = ['first', 'second']
    first_id, second_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        command_id = first_id if json.loads(request.content)['command'] == 'first' else second_id
        return httpx.Response(202, json={'id': command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed'})

    def poll(request):
        if json.loads(request.content)['ids'] == [first_id]:
            return result(api_stub, stdout='first output')
        return httpx.Response(422, json={'detail': 'Result batch exceeds response size limit'})

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(403)
    invoke = configured.chain if phase == 'chain' else configured.run
    commands = ('first', 'second') if phase == 'chain' else ('never submitted',)
    with pytest.raises(PermissionDeniedError) as caught:
        invoke(*commands, state=b'state', infrastructure_retries=1)
    assert caught.value.status_code == 403
    assert [step.stdout for step in caught.value.results] == ['first output']
    assert type(caught.value.__cause__) is APIError
    assert caught.value.__cause__.status_code == 422
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['first', 'second']


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_delete_permission_error_keeps_successful_outputs(entrypoint, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(403)
    invoke = configured.chain if entrypoint == 'chain' else configured.run
    commands = ('first', 'second') if entrypoint == 'chain' else ('first',)
    with pytest.raises(PermissionDeniedError) as caught:
        invoke(*commands, state=b'state', infrastructure_retries=1)
    assert [step.stdout for step in caught.value.results] == ['ok\n'] * len(commands)
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == list(commands)


@pytest.mark.parametrize('entrypoint', ['run-after-prepare', 'chain'])
@pytest.mark.parametrize('delete_status', [202, 403])
@pytest.mark.parametrize('custom', [False, True])
def test_cleanup_keeps_successful_and_unsuccessful_outputs(entrypoint, delete_status, custom, configured, api_stub):
    if entrypoint == 'run-after-prepare':
        configured.prepare = ['first']
    first_id, second_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        command_id = first_id if json.loads(request.content)['command'] == 'first' else second_id
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        if json.loads(request.content)['ids'] == [first_id]:
            return result(api_stub, stdout='first output')
        return result(SimpleNamespace(command_id=second_id), stdout='second output', success=False, returncode=42)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(delete_status)
    invoke = configured.chain if entrypoint == 'chain' else configured.run
    commands = ('first', 'second') if entrypoint == 'chain' else ('second',)
    user_error = ValueError('Caller policy')
    underlying = ValueError if custom else NotSuccessfulRunError
    expected = PermissionDeniedError if delete_status == 403 else underlying
    with pytest.raises(expected) as caught:
        invoke(*commands, exception=user_error if custom else True, state=b'state', infrastructure_retries=1)
    if delete_status == 403:
        assert [(step.stdout, step.returncode) for step in caught.value.results] == [('first output', 0), ('second output', 42)]
        assert isinstance(caught.value.__context__, underlying)
        if custom:
            assert caught.value.__context__ is user_error
    elif custom:
        assert caught.value is user_error
    else:
        assert caught.value.result.returncode == 42


@pytest.mark.parametrize('entrypoint', ['run-after-prepare', 'chain'])
def test_denied_submission_and_cleanup_keep_the_completed_prefix(entrypoint, configured, api_stub):
    if entrypoint == 'run-after-prepare':
        configured.prepare = ['first']
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        if json.loads(request.content)['command'] == 'second':
            return httpx.Response(403)
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(403)
    invoke = configured.chain if entrypoint == 'chain' else configured.run
    commands = ('first', 'second') if entrypoint == 'chain' else ('second',)
    with pytest.raises(PermissionDeniedError) as caught:
        invoke(*commands, state=b'state', infrastructure_retries=1)
    assert [step.stdout for step in caught.value.results] == ['ok\n']
    assert type(caught.value.__context__) is PermissionDeniedError
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('prepared', [False, True])
@pytest.mark.parametrize('delete_status', [202, 403])
def test_cancelling_before_the_next_command_keeps_completed_outputs_for_cleanup(prepared, delete_status, configured, api_stub):
    if prepared:
        configured.prepare = ['first']
    completed = threading.Event()

    def poll(_request):
        completed.set()
        return result(api_stub, stdout='completed first step')

    def cancelled():
        return threading.current_thread() is threading.main_thread() and completed.is_set()

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(delete_status)
    commands = ('never submitted',) if prepared else ('first', 'never submitted')
    expected = PermissionDeniedError if delete_status == 403 else InterruptedChainError
    with pytest.raises(expected) as caught:
        configured.chain(*commands, exception=True, token=ConditionToken(cancelled), state=b'state', infrastructure_retries=1)
    if delete_status == 403:
        assert [step.stdout for step in caught.value.results] == ['completed first step']
        assert type(caught.value.__context__) is InterruptedChainError
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['first']


def test_a_closed_isolate_keeps_its_results_when_another_call_is_rejected_during_cleanup(configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    deleting = threading.Event()
    release = threading.Event()

    def refuse(_request):
        deleting.set()
        assert release.wait(2)
        return httpx.Response(403)

    api_stub.routes['DELETE', path] = refuse
    with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        completed = isolate.run('work')
        disposal = executor.submit(isolate.kill)
        try:
            assert deleting.wait(2)
            with pytest.raises(IsolateClosedError):
                isolate.run('never submitted')
        finally:
            release.set()
        with pytest.raises(PermissionDeniedError) as caught:
            disposal.result(timeout=2)
    assert caught.value.results == (completed,)
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['work']


@pytest.mark.parametrize(('commands', 'exception'), [((), False), (('work',), False), (('work',), True)])
def test_closed_isolate_handles_an_empty_or_pre_cancelled_chain_locally(commands, exception, configured, api_stub):
    isolate = configured.get(b'state')
    isolate.kill()
    before = len(api_stub.requests)
    token = SimpleToken(cancelled=True)
    if exception:
        with pytest.raises(InterruptedChainError):
            isolate.chain(*commands, token=token, exception=True)
    else:
        assert [step.success for step in isolate.chain(*commands, token=token)] == [False] * len(commands)
    assert len(api_stub.requests) == before


@pytest.mark.parametrize(('reader', 'delete_status', 'read_error'), [
    (None, 202, None), ('read', 202, None), ('get_benchmarks', 403, None), ('read', 403, None),
    ('get_benchmarks', 403, MetadataError), ('read', 403, APIError),
])
def test_close_between_chain_steps_preserves_the_first_result(reader, delete_status, read_error, configured, api_stub):
    first_finished, closing, delete_sent = (threading.Event() for _ in range(3))
    owner = threading.current_thread()

    def check_token():
        if threading.current_thread() is owner and first_finished.is_set():
            closing.set()
            assert delete_sent.wait(2)
            if reader is not None:
                disposal.result(timeout=2)
        return False

    def poll(_request):
        first_finished.set()
        return result(api_stub, stdout='first output')

    def delete(_request):
        delete_sent.set()
        return httpx.Response(delete_status)

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = delete
    if read_error is MetadataError:
        api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = lambda _request: httpx.Response(503)
    if read_error is APIError:
        api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/snapshots'] = lambda _request: httpx.Response(409, json={
            'detail': 'Agent is not accepting work',
        })
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def close_between_steps():
            assert closing.wait(2)
            if reader is not None:
                if read_error is None:
                    getattr(isolate, reader)()
                else:
                    with pytest.raises(read_error):
                        getattr(isolate, reader)()
            isolate.kill()

        disposal = executor.submit(close_between_steps)
        expected = PermissionDeniedError if delete_status == 403 else IsolateClosedError
        with pytest.raises(expected) as caught:
            isolate.chain('first', 'next', token=ConditionToken(check_token, suppress_exceptions=False))
        if delete_status == 202:
            disposal.result(timeout=2)
    assert [step.stdout for step in caught.value.results] == ['first output']
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize(('reader', 'refused_snapshot'), [
    ('get_benchmarks', False), ('read', False), ('get_benchmarks', True), ('read', True), (None, True),
])
def test_token_callback_read_failure_preserves_the_first_result(reader, refused_snapshot, configured, api_stub):
    first_finished = threading.Event()
    owner = threading.current_thread()

    def poll(_request):
        first_finished.set()
        return result(api_stub, stdout='first output')

    api_stub.routes['POST', '/v1/commands/results'] = poll
    if refused_snapshot:
        api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/snapshots'] = lambda _request: httpx.Response(409, json={
            'detail': 'Agent is not accepting work',
        })
    with configured.scope as isolate:
        def check_token():
            if threading.current_thread() is owner and first_finished.is_set():
                if reader is None:
                    isolate.read()
                else:
                    if refused_snapshot:
                        with pytest.raises(APIError):
                            isolate.read()
                    isolate.kill()
                    getattr(isolate, reader)()
            return False

        with pytest.raises(APIError if reader is None else IsolateClosedError) as caught:
            isolate.chain('first', 'next', token=ConditionToken(check_token, suppress_exceptions=False))
    assert [step.stdout for step in caught.value.results] == ['first output']
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize('outcome', ['host-lost', 'still-ready', 'known-result', 'unknown-result'])
def test_nested_snapshot_rejection_only_retries_with_proven_loss_and_no_commands(outcome, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    owner = threading.current_thread()
    active, allocations, submitted, completed = [], [], [], []
    snapshot_attempts = []
    get = configured.get

    def keep_current(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def create(_request):
        api_stub.isolate_id = next(identifiers)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        submitted.append(json.loads(request.content)['command'])
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        command = submitted[-1]
        if command == 'unknown':
            return httpx.Response(503)
        completed.append(command)
        return result(api_stub, stdout=command)

    def cleanup(_request):
        reason = None if outcome == 'still-ready' else 'agent_lease_expired'
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'destroying', error=reason))

    def reject_snapshot(_request):
        snapshot_attempts.append(first)
        return httpx.Response(409, json={'detail': 'Agent is not accepting work'})

    monkeypatch.setattr(configured, 'get', keep_current)
    path = f'/v1/isolates/{first}'
    api_stub.routes.update({
        ('POST', '/v1/isolates'): create,
        ('POST', f'{path}/snapshots'): reject_snapshot,
        ('GET', path): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub)),
        ('DELETE', path): cleanup,
        ('POST', f'{path}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
    })
    if outcome == 'unknown-result':
        for action in ('statuses', 'cancel'):
            api_stub.routes['POST', f'/v1/commands/{action}'] = lambda _: httpx.Response(503)
        api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _: httpx.Response(503)

    prefix = ['first'] if outcome == 'known-result' else []

    def check_token():
        if threading.current_thread() is owner and active and not snapshot_attempts and submitted == completed == prefix:
            if outcome == 'unknown-result':
                with pytest.raises(APIError) as rejected:
                    active[0].read()
                with pytest.raises(ServerUnavailableError):
                    active[0].run('unknown')
                raise rejected.value
            active[0].read()
        return False

    token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
    if outcome == 'host-lost':
        steps = configured.chain('next', token=token, state=b'state', infrastructure_retries=1)
        assert [step.stdout for step in steps] == ['next']
        assert allocations == [first, replacement]
        assert submitted == ['next']
    else:
        with pytest.raises(APIError) as caught:
            configured.chain(*prefix, 'next', token=token, state=b'state', infrastructure_retries=1)
        assert type(caught.value) is APIError
        assert caught.value.status_code == 409
        assert [step.stdout for step in caught.value.results] == prefix
        assert allocations == [first]
        assert submitted == (['unknown'] if outcome == 'unknown-result' else prefix)
    assert snapshot_attempts == [first]
    assert sum(r.method == 'DELETE' and r.url.path == path for r in api_stub.requests) == 1


@pytest.mark.parametrize('timing', ['before', 'after', 'after-unknown-command', 'after-interrupted-output'])
def test_independent_completion_does_not_hide_a_rejected_snapshot(timing, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    owner = threading.current_thread()
    ids = iter((first, replacement))
    active, allocations, submissions, reads = [], [], [], []
    observe = threading.Event()
    get = configured.get
    path = f'/v1/isolates/{first}'

    def remember_current(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def reject(_request):
        reads.append(first)
        return httpx.Response(409, json={'detail': 'Agent is not accepting work'})

    def submit(request):
        submissions.append((api_stub.isolate_id, json.loads(request.content)['command']))
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        command = submissions[-1][1]
        if command == 'unknown':
            return result(api_stub, success=None)
        if command == 'interrupted-output':
            return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(api_stub, stdout=command)

    def read_output(_request):
        raise TimeoutError('The caller interrupted collection of the command output.')

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'{path}/snapshots'): reject,
        ('GET', path): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub)),
        ('DELETE', path): lambda _: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired')),
        ('POST', f'{path}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): read_output,
    })
    monkeypatch.setattr(configured, 'get', remember_current)

    def independent_task():
        assert observe.wait(2)
        return active[0].run('independent')

    with ThreadPoolExecutor(max_workers=1) as executor:
        work = executor.submit(independent_task)

        def wait_independent():
            observe.set()
            assert work.result(timeout=2).stdout == 'independent'

        def check_token():
            if threading.current_thread() is owner and active and not reads:
                if timing == 'before':
                    wait_independent()
                if timing == 'after-interrupted-output':
                    with pytest.raises(TimeoutError):
                        active[0].run('interrupted-output')
                try:
                    active[0].read()
                except APIError:
                    if timing == 'after-unknown-command':
                        with pytest.raises(ProtocolError):
                            active[0].run('unknown')
                    if timing != 'before':
                        wait_independent()
                    raise
            return False

        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        if timing in ('after-unknown-command', 'after-interrupted-output'):
            with pytest.raises(APIError) as caught:
                configured.chain('next', token=token, state=b'state', infrastructure_retries=1)
            assert caught.value.status_code == 409
            assert allocations == [first]
            attempted = 'unknown' if timing == 'after-unknown-command' else 'interrupted-output'
            assert submissions == [(first, attempted), (first, 'independent')]
        else:
            results = configured.chain('next', token=token, state=b'state', infrastructure_retries=1)
            assert [step.stdout for step in results] == ['next']
            assert allocations == [first, replacement]
            assert submissions == [(first, 'independent'), (replacement, 'next')]


@pytest.mark.parametrize('entrypoint', ['chain', 'install'])
def test_snapshot_rejection_through_nested_chains_keeps_outer_results(entrypoint, configured, api_stub):
    owner = threading.current_thread()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    completed = []

    def poll(_request):
        completed.append('first')
        return result(api_stub, stdout='first')

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _: httpx.Response(409, json={'detail': 'Agent is not accepting work'})
    api_stub.routes['GET', path] = lambda _: httpx.Response(200, json=isolate_payload(api_stub))
    with configured.scope as isolate:
        def inner():
            isolate.read()
            return False

        def outer():
            if threading.current_thread() is owner and completed:
                isolate.chain('nested', token=ConditionToken(inner, suppress_exceptions=False))
            return False

        with pytest.raises(APIError) as caught:
            getattr(isolate, entrypoint)('first', 'next', token=ConditionToken(outer, suppress_exceptions=False))
        assert caught.value.status_code == 409
        assert [step.stdout for step in caught.value.results] == ['first']
        assert not any(r.method == 'DELETE' for r in api_stub.requests)
    submitted = [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')]
    assert submitted == ['first' if entrypoint == 'chain' else pip_install('first')]


@pytest.mark.parametrize(('submission', 'followup', 'proof'), [
    ('accepted', 'read', 'delete'),
    ('accepted', 'get_benchmarks', 'probe'),
    ('lost-acknowledgement', 'read', 'probe'),
    ('malformed-result', 'read', 'probe'),
    ('accepted', 'foreign-loss', 'external'),
    ('accepted', 'external-error', 'external'),
    ('encoding-error', 'external-error', 'external'),
    ('retry-encoding-error', 'external-error', 'external'),
])
def test_followup_loss_can_only_replay_a_callback_after_definite_nonacceptance(submission, followup, proof, configured, api_stub, monkeypatch, request):  # noqa: PLR0913, PLR0915
    encoding_error = submission in ('encoding-error', 'retry-encoding-error')
    configured.settings.retry_attempts = 2 if submission == 'retry-encoding-error' else 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    owner = threading.current_thread()
    active, allocations, submitted = [], [], []
    get = configured.get
    checking_after_failure = False

    if followup == 'foreign-loss':
        foreign_id = api_stub.isolate_id = str(uuid4())
        foreign = get(b'state')
        request.addfinalizer(foreign.kill)
        foreign_path = f'/v1/isolates/{foreign_id}'
        api_stub.routes['POST', f'{foreign_path}/commands'] = lambda _: httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.routes['GET', foreign_path] = lambda _: httpx.Response(200, json={
            **isolate_payload(api_stub, 'failed', error='agent_lease_expired'), 'id': foreign_id,
        })
        api_stub.isolate_id = first

    def keep_current(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        if encoding_error and api_stub.isolate_id == first:
            client = isolate._api._client
            build_request = client.build_request

            def encode(method, url, **kwargs):
                if url.endswith('/commands') and (submission == 'encoding-error' or submitted):
                    'file-\udcff'.encode()
                return build_request(method, url, **kwargs)

            monkeypatch.setattr(client, 'build_request', encode)
        return isolate

    def create(_request):
        api_stub.isolate_id = next(identifiers)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        submitted.append((api_stub.isolate_id, json.loads(request.content)['command']))
        if api_stub.isolate_id == first and submission in ('lost-acknowledgement', 'retry-encoding-error'):
            raise httpx.ReadError('No acknowledgement arrived.', request=request)
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if api_stub.isolate_id != first:
            return result(api_stub)
        if submission == 'malformed-result':
            return result(api_stub, success=None)
        return httpx.Response(503)

    def inspect_isolate(_request):
        state = isolate_payload(api_stub)
        if checking_after_failure and proof == 'probe':
            state.update(status='failed', error='agent_lease_expired')
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=state)

    monkeypatch.setattr(configured, 'get', keep_current)
    path = f'/v1/isolates/{first}'
    api_stub.routes.update({
        ('POST', '/v1/isolates'): create,
        ('POST', f'{path}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('POST', f'{path}/snapshots'): lambda _: httpx.Response(409, json={'detail': 'Agent is not accepting work'}),
        ('POST', '/v1/commands/results'): poll,
        ('POST', '/v1/commands/statuses'): lambda _: httpx.Response(503),
        ('POST', '/v1/commands/cancel'): lambda _: httpx.Response(503),
        ('GET', f'/v1/commands/{api_stub.command_id}'): lambda _: httpx.Response(503),
        ('GET', path): inspect_isolate,
        ('DELETE', path): lambda _: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, 'destroying', error='agent_lease_expired',
        )),
    })

    def check_token():
        nonlocal checking_after_failure
        if threading.current_thread() is owner and active and not checking_after_failure:
            error = {'malformed-result': ProtocolError, 'encoding-error': UnicodeEncodeError, 'retry-encoding-error': UnicodeEncodeError}
            with pytest.raises(error.get(submission, ServerUnavailableError)):
                active[0].run('publish')
            checking_after_failure = True
            if followup == 'foreign-loss':
                foreign.run('check the other isolate')
            if followup == 'external-error':
                raise InfrastructureError('An independent service became unavailable.')
            getattr(active[0], followup)()
        return False

    token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
    invoke = configured.run if followup == 'external-error' else configured.chain
    if submission == 'encoding-error':
        assert configured.run('next', token=token, state=b'state', infrastructure_retries=1).success
        assert allocations == [first, replacement]
        assert submitted == [(replacement, 'next')]
        return
    with pytest.raises(ServerUnavailableError if proof == 'delete' else IsolateUnavailableError) as caught:
        invoke('next', token=token, state=b'state', infrastructure_retries=1)
    if proof != 'delete':
        assert type(caught.value) is IsolateUnavailableError
        expected_cause = InfrastructureError if followup == 'external-error' else IsolateLostError
        assert isinstance(caught.value.__cause__, expected_cause)
    assert allocations == [first]
    assert submitted == [(first, 'publish')]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize(('policy_kind', 'publication'), [
    *[(kind, phase) for kind in ('class', 'instance', 'constructor') for phase in ('none', 'token')],
    *[('constructor', phase) for phase in ('constructor', 'nested', 'concurrent', 'rejected')],
    ('class', 'nested-token'),
])
def test_command_failure_policy_respects_unconfirmed_callback_work(entrypoint, policy_kind, publication, configured, api_stub, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    owner = threading.current_thread()
    active, allocated, submitted = [], [], []
    entered = set()
    get = configured.get

    def keep_current(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def allocate(_request):
        api_stub.isolate_id = next(identifiers)
        allocated.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        command = json.loads(request.content)['command']
        submitted.append((api_stub.isolate_id, command))
        if command == 'publish' and publication == 'rejected':
            return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if submitted[-1] == (first, 'publish'):
            return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        if submitted[-1] == (first, 'verify'):
            return result(api_stub, success=False, returncode=1)
        if submitted[-1] == (first, 'report') and publication in ('nested', 'nested-token'):
            return result(api_stub, success=False, returncode=1)
        return result(api_stub)

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'/v1/isolates/{first}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
    })
    monkeypatch.setattr(configured, 'get', keep_current)

    def publish(isolate):
        with pytest.raises(APIError if publication == 'rejected' else ServerUnavailableError):
            isolate.run('publish')

    def check_token():
        if publication in ('token', 'nested-token') and threading.current_thread() is owner and active and active[0] not in entered:
            isolate = active[0]
            entered.add(isolate)
            if api_stub.isolate_id == first:
                if publication == 'nested-token':
                    with pytest.raises(ReportError):
                        isolate.run('report', exception=ReportError)
                else:
                    publish(isolate)
        return False

    class ReportError(RuntimeError):
        def __init__(self, message):
            publish(active[0])
            super().__init__(message)

    class VerifyError(RuntimeError):
        def __init__(self, _message):
            isolate = active[0]
            if publication == 'nested':
                with pytest.raises(ReportError):
                    isolate.run('report', exception=ReportError)
            else:
                if publication in ('constructor', 'concurrent', 'rejected'):
                    publish(isolate)
                if publication == 'concurrent':
                    with ThreadPoolExecutor(max_workers=1) as executor:
                        assert executor.submit(isolate.run, 'report').result(timeout=2).success
                else:
                    assert isolate.run('report').success
            raise InfrastructureError('The error reporting service became unavailable.')

    policy = {'class': InfrastructureError, 'instance': InfrastructureError('Verify policy'), 'constructor': VerifyError}[policy_kind]
    token = SimpleToken() if publication in ('none', 'rejected') else ConditionToken(
        check_token, caching=False, suppress_exceptions=False,
    )
    invoke = getattr(configured, entrypoint)
    initial_commands = {
        'none': ['verify'], 'token': ['publish', 'verify'], 'nested': ['verify', 'report', 'publish'],
        'nested-token': ['report', 'publish', 'verify'],
    }.get(publication, ['verify', 'publish'])
    if policy_kind == 'constructor' and publication != 'nested':
        initial_commands.append('report')
    expected = [(first, command) for command in initial_commands]
    if publication not in ('none', 'rejected'):
        with pytest.raises(IsolateUnavailableError) as caught:
            invoke('verify', state=b'state', token=token, exception=policy, infrastructure_retries=1)
        assert type(caught.value.__cause__) is InfrastructureError
        assert len(caught.value.results) == (2 if publication == 'nested-token' else 1)
        assert allocated == [first]
        assert submitted == expected
    else:
        invoke('verify', state=b'state', token=token, exception=policy, infrastructure_retries=1)
        assert allocated == [first, replacement]
        assert submitted == [*expected, (replacement, 'verify')]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('phase', ['policy', 'token', 'allocation', 'allocation-before-loss'])
@pytest.mark.parametrize('rejected', [False, True])
def test_synchronous_callback_cannot_replay_an_unconfirmed_command_on_another_isolate(entrypoint, phase, rejected, configured, api_stub, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    foreign_id = api_stub.isolate_id = str(uuid4())
    identifiers = iter((first, replacement))
    owner = threading.current_thread()
    allocated, active, submitted = [], [], []
    checked_allocation = False
    get = configured.get

    with configured.scope(state=b'state') as reporter:
        def allocate(_request):
            api_stub.isolate_id = next(identifiers)
            allocated.append(api_stub.isolate_id)
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

        def submit(request):
            isolate_id = request.url.path.split('/')[-2]
            submitted.append((isolate_id, json.loads(request.content)['command']))
            if isolate_id == foreign_id and rejected:
                return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})
            if isolate_id == first and phase == 'allocation-before-loss':
                return httpx.Response(409, json={'detail': 'Isolate is not ready'})
            api_stub.command_id = str(uuid4())
            return httpx.Response(202, json={'id': api_stub.command_id, 'isolate_id': isolate_id, 'queued_deadline': LIVE_EXPIRY})

        def poll(_request):
            isolate_id, _command = submitted[-1]
            if isolate_id == foreign_id:
                return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
            if isolate_id == first and phase == 'policy':
                return result(api_stub, success=False, returncode=1, stdout='verification failed')
            return result(api_stub)

        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            **{('POST', f'/v1/isolates/{isolate_id}/commands'): submit for isolate_id in (first, replacement, foreign_id)},
            ('GET', f'/v1/isolates/{foreign_id}'): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json={**isolate_payload(api_stub), 'id': foreign_id}),
            ('GET', f'/v1/isolates/{first}'): lambda _: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired')),
            ('POST', '/v1/commands/results'): poll,
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })

        def keep_current(state, token):
            active.clear()
            isolate = get(state, token=token)
            active[:] = [isolate]
            return isolate

        def publish():
            with pytest.raises(APIError if rejected else ServerUnavailableError):
                reporter.run('publish')

        def check_token():
            nonlocal checked_allocation
            if threading.current_thread() is owner:
                if phase == 'token' and active and active[0].get_id().endswith(first):
                    publish()
                    raise InfrastructureError('The reporting service became unavailable.')
                if phase in ('allocation', 'allocation-before-loss') and not checked_allocation:
                    checked_allocation = True
                    publish()
                    if phase == 'allocation':
                        raise InfrastructureError('The reporting service became unavailable.')
            return False

        class VerifyError(RuntimeError):
            def __init__(self, _message):
                publish()
                raise InfrastructureError('The reporting service became unavailable.')

        monkeypatch.setattr(configured, 'get', keep_current)
        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        invoke = getattr(configured, entrypoint)
        expected = [(first, 'verify'), (foreign_id, 'publish')] if phase == 'policy' else [(foreign_id, 'publish')]
        if phase == 'allocation-before-loss':
            expected.append((first, 'verify'))
        if rejected:
            invoke('verify', state=b'state', token=token, exception=VerifyError, infrastructure_retries=1)
            assert allocated == ([first] if phase == 'allocation' else [first, replacement])
            assert submitted == [*expected, (allocated[-1], 'verify')]
        else:
            with pytest.raises(IsolateUnavailableError) as caught:
                invoke('verify', state=b'state', token=token, exception=VerifyError, infrastructure_retries=1)
            assert type(caught.value.__cause__) is (IsolateLostError if phase == 'allocation-before-loss' else InfrastructureError)
            assert [step.stdout for step in caught.value.results] == (['verification failed'] if phase == 'policy' else [])
            assert allocated == ([] if phase == 'allocation' else [first])
            assert submitted == expected


def test_a_copied_setup_context_does_not_retain_a_closed_isolate(configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/commands'] = lambda _: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    api_stub.routes['GET', path] = lambda _: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
    captured = []

    def capture_context():
        if not captured:
            captured.append(copy_context())
        return False

    with configured.scope(token=ConditionToken(capture_context, suppress_exceptions=False)) as isolate:
        reference, thread = weakref.ref(isolate), isolate._lease.thread
        with pytest.raises(IsolateLostError):
            isolate.run('work')
    del isolate
    gc.collect()
    assert len(captured) == 1
    assert not thread.is_alive()
    assert reference() is None


@pytest.mark.parametrize(('receipt', 'expected', 'may_have_run'), [
    ('oversized', ProtocolError, True),
    ('denied-on-retry', PermissionDeniedError, True),
    ('interrupted-submission', TimeoutError, True),
    ('interrupted-receipt', KeyboardInterrupt, True),
    ('interrupted-pending-clear', KeyboardInterrupt, True),
    ('interrupted-handoff', KeyboardInterrupt, True),
    ('interrupted-preaccept-probe', KeyboardInterrupt, False),
    ('denied', PermissionDeniedError, False),
    ('quota', APIError, False),
])
def test_no_replay_when_a_command_submission_receipt_cannot_be_read(receipt, expected, may_have_run, configured, api_stub, monkeypatch):  # noqa: PLR0913, PLR0915
    configured.settings.renew_interval = 0.025
    configured.settings.retry_attempts = 2 if receipt == 'denied-on-retry' else 1
    configured.settings.max_response_bytes = 1024
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    path = f'/v1/isolates/{first}'
    owner = threading.current_thread()
    renewing, release_renewal = threading.Event(), threading.Event()
    active, allocations, published, keys = [], [], [], []
    attempted = set()
    get = configured.get
    publication = 'publish ' + 'x' * (2048 if receipt == 'oversized' else 12)

    class InterruptedReceipt(httpx.SyncByteStream):
        def __iter__(self):
            yield b'{'
            raise KeyboardInterrupt('Interrupted while reading the acknowledgement.')

    def keep_current(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def create(_request):
        api_stub.isolate_id = next(identifiers)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def renew(_request):
        renewing.set()
        assert release_renewal.wait(3)
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    def submit(request):
        command = json.loads(request.content)['command']
        if command == publication:
            if api_stub.isolate_id == first:
                assert renewing.wait(3)
                keys.append(request.headers['Idempotency-Key'])
                if receipt == 'denied' or (receipt == 'denied-on-retry' and len(keys) == 2):
                    return httpx.Response(403)
                if receipt == 'interrupted-preaccept-probe':
                    return httpx.Response(409, json={'detail': 'Isolate is not ready'})
                if receipt == 'quota':
                    return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})
            published.append(api_stub.isolate_id)
            if api_stub.isolate_id == first:
                if receipt == 'denied-on-retry':
                    raise httpx.ReadError('The successful response was lost.', request=request)
                if receipt == 'interrupted-submission':
                    raise TimeoutError('Interrupted while waiting for the acknowledgement.')
                if receipt == 'interrupted-receipt':
                    return httpx.Response(202, stream=InterruptedReceipt())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued',
            'queued_deadline': LIVE_EXPIRY, 'command': command if api_stub.isolate_id == first else None,
        })

    def inspect(_request):
        if receipt == 'interrupted-preaccept-probe' and threading.current_thread() is owner and not release_renewal.is_set():
            raise KeyboardInterrupt('Interrupted while diagnosing a definitively rejected command.')
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, 'failed', error='agent_lease_expired',
        ))

    api_stub.routes.update({
        ('POST', '/v1/isolates'): create,
        ('POST', f'{path}/renew'): renew,
        ('GET', path): inspect,
        ('POST', f'{path}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
    })
    monkeypatch.setattr(configured, 'get', keep_current)
    if receipt == 'interrupted-pending-clear':
        set_pending = _Lease.set_pending

        def interrupt_when_cleared(lease, pending):
            set_pending(lease, pending)
            if lease.isolate_id == first and pending is None:
                raise KeyboardInterrupt('Interrupted after clearing the pending command.')

        monkeypatch.setattr(_Lease, 'set_pending', interrupt_when_cleared)
    if receipt == 'interrupted-handoff':
        api_stub.routes['POST', '/v1/commands/results'] = lambda _: result(api_stub, stdout='recorded publication')
        execute = MutacompIsolate._execute

        def interrupt_after_result(isolate, command, token):
            output = execute(isolate, command, token)
            if api_stub.isolate_id == first and command == publication:
                raise KeyboardInterrupt('Interrupted before returning the result.')
            return output

        monkeypatch.setattr(MutacompIsolate, '_execute', interrupt_after_result)

    def check_token():
        if threading.current_thread() is owner and active and active[0] not in attempted:
            isolate = active[0]
            attempted.add(isolate)
            if api_stub.isolate_id == first:
                try:
                    with pytest.raises(expected):
                        isolate.run(publication)
                finally:
                    release_renewal.set()
                isolate._lease.thread.join(timeout=2)
                assert not isolate._lease.thread.is_alive()
                isolate.get_benchmarks()
            else:
                assert isolate.run(publication).success
        return False

    token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
    if may_have_run:
        outcome_error = IsolateChainInterruptedError if receipt == 'interrupted-handoff' else IsolateUnavailableError
        with pytest.raises(outcome_error) as caught:
            configured.chain('next', token=token, state=b'state', infrastructure_retries=1)
        assert type(caught.value) is outcome_error
        assert isinstance(caught.value.__cause__, IsolateLostError)
        if receipt == 'interrupted-handoff':
            assert [step.stdout for step in caught.value.results] == ['recorded publication']
        assert allocations == published == [first]
    else:
        assert configured.chain('next', token=token, state=b'state', infrastructure_retries=1)[0].success
        assert allocations == [first, replacement]
        assert published == [replacement]
    if receipt == 'denied-on-retry':
        assert len(keys) == 2
        assert keys[0] == keys[1]


@pytest.mark.parametrize('concurrent_reader', [False, True])
def test_independent_lease_denials_keep_their_own_work_context(concurrent_reader, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.05
    owner = threading.current_thread()
    first_poll = threading.Event()
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def renew(_request):
        assert first_poll.wait(2)
        return httpx.Response(403)

    def poll(_request):
        first_poll.set()
        return result(api_stub, stdout='completed command')

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', '/v1/commands/results'] = poll

    with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def check_token():
            if threading.current_thread() is owner and first_poll.is_set():
                assert isolate._lease.stop.wait(2)
                with pytest.raises(PermissionDeniedError) as original:
                    isolate.get_benchmarks()
                if concurrent_reader:
                    other = executor.submit(isolate.get_benchmarks).exception(timeout=2)
                    assert isinstance(other, PermissionDeniedError)
                    assert not other.results
                raise original.value
            return False

        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        with pytest.raises(PermissionDeniedError) as stopped:
            isolate.chain('first', 'never submitted', token=token)

    assert [step.stdout for step in stopped.value.results] == ['completed command']


@pytest.mark.parametrize('snapshot', [False, True])
def test_command_rejection_preserves_the_cause_of_a_previously_observed_lease_error(snapshot, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.03
    worker_may_fail = threading.Event()
    observed = []
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def renew(_request):
        assert worker_may_fail.wait(2)
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    def snapshot_status(_request):
        worker_may_fail.set()
        assert isolate._lease.stop.wait(2)
        return httpx.Response(503)

    api_stub.routes.update({
        ('POST', f'{path}/renew'): renew,
        ('GET', path): lambda _: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired')),
        ('GET', f'/v1/operations/{api_stub.operation_id}'): snapshot_status,
        ('POST', f'{path}/commands'): lambda _: httpx.Response(409, json={'detail': 'Isolate is not ready'}),
    })

    with configured.scope(state=b'state') as isolate:
        def check_token():
            if not snapshot:
                worker_may_fail.set()
                assert isolate._lease.stop.wait(2)
            read = isolate.read if snapshot else isolate.get_benchmarks
            with pytest.raises(IsolateLostError) as saved:
                read()
            reason = saved.value.__cause__
            assert type(reason) is (ServerUnavailableError if snapshot else APIError)
            observed.append((saved.value, reason))
            return False

        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateLostError) as caught:
            isolate.run('work', token=token)

    saved, reason = observed[0]
    assert saved.__cause__ is reason
    assert saved is not caught.value
    assert isinstance(caught.value.__cause__, APIError)
    assert caught.value.__cause__.idempotency_key is not None


def test_an_accepted_command_error_keeps_its_loss_cause_during_later_reads(configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes.update({
        ('POST', '/v1/commands/results'): lambda _: httpx.Response(503),
        ('POST', '/v1/commands/statuses'): lambda _: httpx.Response(503),
        ('POST', '/v1/commands/cancel'): lambda _: httpx.Response(503),
        ('GET', path): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired')),
    })

    with configured.scope(state=b'state') as isolate:
        with pytest.raises(IsolateUnavailableError) as stopped:
            isolate.run('publish')
        loss = stopped.value.__cause__
        assert isinstance(loss, IsolateLostError)
        traceback, context, reason = loss.__traceback__, loss.__context__, loss.__cause__
        assert isinstance(reason, ServerUnavailableError)

        user_error = ValueError('An independent callback failed.')
        try:
            raise user_error
        except ValueError:
            with pytest.raises(IsolateLostError) as later:
                isolate.get_benchmarks()

        assert later.value is not loss
        assert later.value.__context__ is user_error
        assert stopped.value.__cause__ is loss
        assert loss.__cause__ is reason
        assert loss.__traceback__ is traceback
        assert loss.__context__ is context


def test_a_diagnostic_without_exception_links_does_not_retain_its_closed_isolate(configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', path + '/commands'] = lambda _: httpx.Response(403)
    with configured.scope(state=b'state') as isolate:
        reference = weakref.ref(isolate)
        with pytest.raises(PermissionDeniedError):
            isolate.run('denied')
        with pytest.raises(PermissionDeniedError) as caught:
            isolate.get_benchmarks()
        diagnostic = caught.value
        diagnostic.__traceback__ = None
        diagnostic.__cause__ = None
        diagnostic.__context__ = None
        del caught
    del isolate
    gc.collect()

    assert diagnostic.status_code == 403
    assert all(client.is_closed for client in api_stub.clients)
    assert reference() is None


@pytest.mark.parametrize('later_cleanup_error', [False, True])
def test_snapshot_failure_provenance_does_not_retain_a_closed_isolate(later_cleanup_error, configured, api_stub):
    configured.settings.retry_attempts = 1
    owner = threading.current_thread()
    completed = threading.Event()
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def poll(_request):
        completed.set()
        return result(api_stub, stdout='completed step')

    api_stub.routes.update({
        ('POST', '/v1/commands/results'): poll,
        ('POST', path + '/snapshots'): lambda _: httpx.Response(409, json={'detail': 'Agent is not accepting work'}),
        ('GET', path): lambda _: httpx.Response(200, json=isolate_payload(api_stub)),
    })
    if later_cleanup_error:
        api_stub.routes['DELETE', path] = lambda _: httpx.Response(403)

    def collect_diagnostic():
        saved = []
        with configured.scope(state=b'state') as isolate:
            reference = weakref.ref(isolate)

            def check_token():
                if threading.current_thread() is owner and completed.is_set():
                    if later_cleanup_error:
                        with pytest.raises(APIError) as rejected:
                            isolate.read()
                        saved.append(rejected.value)
                        isolate.kill()
                    else:
                        isolate.read()
                return False

            token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
            with pytest.raises(PermissionDeniedError if later_cleanup_error else APIError) as caught:
                isolate.chain('first', 'next', token=token)
        diagnostic = saved[0] if later_cleanup_error else caught.value
        diagnostic.__traceback__ = None
        diagnostic.__context__ = None
        diagnostic.__cause__ = None
        return diagnostic, reference

    diagnostic, reference = collect_diagnostic()
    assert [step.stdout for step in diagnostic.results] == ([] if later_cleanup_error else ['completed step'])
    assert diagnostic.status_code == 409
    assert all(client.is_closed for client in api_stub.clients)
    gc.collect()
    assert reference() is None


@pytest.mark.parametrize('accepted', [False, True])
def test_command_and_concurrent_renewal_keep_separate_failure_causes(accepted, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    started, classified, finish_renewal = (threading.Event() for _ in range(3))
    keys = []
    observe_state, fail = _Lease.observe_state, _Lease.fail

    def renew(_request):
        assert started.wait(3)
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    def submit(request):
        keys.append(request.headers['Idempotency-Key'])
        if accepted:
            return httpx.Response(202, json={'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed'})
        started.set()
        assert classified.wait(3)
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    def poll(_request):
        started.set()
        assert classified.wait(3)
        return httpx.Response(503)

    def hold_renewal(lease, observation, **kwargs):
        observed = observe_state(lease, observation, **kwargs)
        if threading.current_thread() is lease.thread:
            classified.set()
            assert finish_renewal.wait(3)
        return observed

    def finish_before_command_raises(lease, error, **kwargs):
        cause = error.__cause__
        if not accepted and isinstance(error, IsolateLostError) and isinstance(cause, APIError) and cause.idempotency_key is not None:
            finish_renewal.set()
            lease.thread.join(timeout=3)
            assert not lease.thread.is_alive()
        fail(lease, error, **kwargs)

    monkeypatch.setattr(_Lease, 'observe_state', hold_renewal)
    monkeypatch.setattr(_Lease, 'fail', finish_before_command_raises)
    api_stub.routes.update({
        ('POST', f'{path}/renew'): renew,
        ('POST', f'{path}/commands'): submit,
        ('GET', path): lambda _: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired')),
        ('POST', '/v1/commands/results'): poll,
    })

    with configured.scope(state=b'state') as isolate:
        try:
            with pytest.raises(IsolateUnavailableError if accepted else IsolateLostError) as caught:
                isolate.run('work')
            loss = caught.value.__cause__ if accepted else caught.value
            assert isinstance(loss, IsolateLostError)
            reason = loss.__cause__
            assert type(reason) is (ServerUnavailableError if accepted else APIError)
        finally:
            finish_renewal.set()
        isolate._lease.thread.join(timeout=3)
        assert not isolate._lease.thread.is_alive()

    assert len(keys) == 1
    assert loss.__cause__ is reason
    if not accepted:
        assert reason.idempotency_key == keys[0]


@pytest.mark.parametrize(('independent_work', 'reject_snapshot'), [(False, False), (True, False), (False, True), (True, True)])
@pytest.mark.parametrize('caught_in_callback', [False, True])
def test_kill_error_during_a_callback_keeps_results_from_its_chain(independent_work, reject_snapshot, caught_in_callback, configured, api_stub):
    first_finished = threading.Event()
    owner = threading.current_thread()
    commands = []
    reported = []
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        commands.append(json.loads(request.content)['command'])
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if commands[-1] == 'first':
            first_finished.set()
        return result(api_stub, stdout=f'{commands[-1]} output')

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _: httpx.Response(409, json={'detail': 'Agent is not accepting work'})
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(403)
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def check_token():
            if threading.current_thread() is owner and first_finished.is_set():
                assert isolate.run('flush').success
                if independent_work:
                    observation = executor.submit(isolate.run, 'independent')
                    assert observation.result(timeout=2).stdout == 'independent output'
                if reject_snapshot:
                    with pytest.raises(APIError):
                        isolate.read()
                if caught_in_callback:
                    with pytest.raises(PermissionDeniedError) as caught:
                        isolate.kill()
                    reported.extend(step.stdout for step in caught.value.results)
                    return True
                isolate.kill()
            return False

        token = ConditionToken(check_token, suppress_exceptions=False)
        if caught_in_callback:
            assert [step.success for step in isolate.chain('first', 'next', token=token)] == [True, False]
        else:
            with pytest.raises(PermissionDeniedError) as caught:
                isolate.chain('first', 'next', token=token)
            reported.extend(step.stdout for step in caught.value.results)
    assert reported == ['first output', 'flush output']
    assert commands == ['first', 'flush'] + (['independent'] if independent_work else [])


@pytest.mark.parametrize('nested_work', ['chain', 'install'])
@pytest.mark.parametrize(('same_isolate', 'failure'), [
    *((same_isolate, failure) for same_isolate in (True, False) for failure in ('terminal-loss', 'lease-rejection', 'permission-denied')),
    (True, 'lease-expired'),
])
def test_nested_interruption_preserves_the_prefix_of_its_own_isolate(nested_work, same_isolate, failure, configured, api_stub):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    original_id = api_stub.isolate_id
    owner = threading.current_thread()
    first_finished = threading.Event()
    submissions = []
    prefix = PIP_INSTALL_PREFIX if nested_work == 'install' else ''
    terminal_loss = failure == 'terminal-loss'
    expired = failure == 'lease-expired'
    expiry = '2026-12-08T12:01:00Z'

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if command == prefix + 'nested-next' and not terminal_loss:
            if failure == 'permission-denied':
                return httpx.Response(403)
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if submissions[-1] == 'first':
            first_finished.set()
            if expired:
                return result(api_stub, 'cancelled', returncode=None, stdout='first')
        elif terminal_loss:
            return result(api_stub, 'isolate_failed', returncode=None, error='agent_lease_expired', stdout=submissions[-1])
        return result(api_stub, stdout=submissions[-1])

    api_stub.routes['POST', f'/v1/isolates/{original_id}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    if expired:
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
            202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry),
        )
    with configured.scope as isolate, ExitStack() as work:
        nested = isolate
        nested_id = original_id
        if not same_isolate:
            api_stub.isolate_id = nested_id = str(uuid4())
            nested = configured.get(b'state')
            work.callback(nested.kill)
            api_stub.isolate_id = original_id
            api_stub.routes['POST', f'/v1/isolates/{nested_id}/commands'] = submit
        def inspect(_request):
            if expired:
                return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:01:01 GMT'}, json=isolate_payload(api_stub, expires_at=expiry))
            return httpx.Response(200, json={**isolate_payload(api_stub, 'failed', error='agent_lease_expired'), 'id': nested_id})

        api_stub.routes['GET', f'/v1/isolates/{nested_id}'] = inspect

        def check_token():
            if threading.current_thread() is owner and first_finished.is_set():
                if nested_work == 'chain':
                    nested.chain('nested-first', 'nested-next', exception=terminal_loss)
                else:
                    nested.install('nested-first', 'nested-next')
            return False

        wrapper = NotSuccessfulRunError if nested_work == 'chain' else CannotInstallDependencyError
        expected_error = PermissionDeniedError if failure == 'permission-denied' else IsolateChainInterruptedError
        with pytest.raises(wrapper if terminal_loss else expected_error) as caught:
            isolate.chain('first', 'next', token=ConditionToken(check_token, suppress_exceptions=False))
    expected = ['first'] if same_isolate else []
    interruption = caught.value.__cause__ if terminal_loss else caught.value
    assert isinstance(interruption, expected_error)
    assert [step.stdout for step in interruption.results] == [*expected, prefix + 'nested-first']
    assert submissions == ['first', prefix + 'nested-first'] + ([] if terminal_loss else [prefix + 'nested-next'])


@pytest.mark.parametrize('foreign_closed', [True, False])
def test_error_from_another_isolate_keeps_its_own_context(foreign_closed, configured, api_stub):
    first_finished = threading.Event()
    owner = threading.current_thread()
    isolate_id = api_stub.isolate_id
    configured.settings.retry_attempts = 1

    def poll(_request):
        first_finished.set()
        return result(api_stub)

    api_stub.routes['POST', '/v1/commands/results'] = poll
    with configured.scope as isolate:
        other_id = api_stub.isolate_id = str(uuid4())
        other = configured.get(b'state')
        if foreign_closed:
            other.kill()
        else:
            api_stub.routes['POST', f'/v1/isolates/{other_id}/commands'] = lambda _request: httpx.Response(503)
        api_stub.isolate_id = isolate_id

        def check_token():
            if threading.current_thread() is owner and first_finished.is_set():
                if foreign_closed:
                    other.get_benchmarks()
                else:
                    other.run('unavailable')
            return False

        with pytest.raises(IsolateClosedError if foreign_closed else ServerUnavailableError) as caught:
            isolate.chain('first', 'next', token=ConditionToken(check_token, suppress_exceptions=False))
        other.kill()
    assert [step.stdout for step in caught.value.results] == ([] if foreign_closed else ['out'])
    if not foreign_closed:
        assert caught.value._lease_owner is None


@pytest.mark.parametrize(('nested_cancelled', 'independent_command'), [(True, None), (True, 'native'), (True, 'copied'), (False, 'copied')])
def test_returned_callback_result_checks_replay_without_claiming_independent_work(nested_cancelled, independent_command, configured, api_stub):
    configured.settings.retry_attempts = 1
    owner = threading.current_thread()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expiry = '2026-12-08T12:01:00Z'
    submitted = []

    def submit(request):
        command = json.loads(request.content)['command']
        submitted.append(command)
        if command == 'next':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if submitted[-1] == ('nested' if nested_cancelled else 'independent'):
            return result(api_stub, 'cancelled', returncode=None, stdout=submitted[-1])
        return result(api_stub, stdout=submitted[-1])

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:01:01 GMT'}, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'user',
    }])
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def check_token():
            if threading.current_thread() is owner and submitted == ['first']:
                if nested_cancelled:
                    assert isolate.run('nested').status == 'cancelled'
                if independent_command is not None:
                    if independent_command == 'copied':
                        independent = executor.submit(copy_context().run, isolate.run, 'independent')
                    else:
                        independent = executor.submit(isolate.run, 'independent')
                    assert independent.result(timeout=2).success is nested_cancelled
            return False

        expected_error = IsolateChainInterruptedError if nested_cancelled else IsolateLeaseExpiredError
        with pytest.raises(expected_error) as caught:
            isolate.chain('first', 'next', token=ConditionToken(check_token, suppress_exceptions=False))
    prefix = ['first', 'nested'] if nested_cancelled else ['first']
    assert [step.stdout for step in caught.value.results] == prefix
    assert submitted == prefix + (['next'] if independent_command is None else ['independent', 'next'])


@pytest.mark.parametrize('when', ['same-callback', 'later-callback', 'before-chain'])
def test_saved_snapshot_error_keeps_results_from_its_chain(when, configured, api_stub):
    configured.settings.retry_attempts = 1
    owner = threading.current_thread()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submitted = []

    def submit(request):
        submitted.append(json.loads(request.content)['command'])
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(409, json={'detail': 'Agent is not accepting work'})
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, stdout=submitted[-1])
    with configured.scope as isolate:
        saved = []

        def save_error():
            with pytest.raises(APIError) as caught:
                isolate.read()
            saved.append(caught.value)

        if when == 'before-chain':
            save_error()

        def check_token():
            if threading.current_thread() is owner:
                if submitted == ['first']:
                    if when == 'before-chain':
                        raise saved[0]
                    save_error()
                    if when == 'same-callback':
                        assert isolate.run('flush').success
                        raise saved[0]
                if submitted == ['first', 'middle']:
                    raise saved[0]
            return False

        with pytest.raises(APIError) as caught:
            isolate.chain('first', 'middle', 'next', token=ConditionToken(check_token, suppress_exceptions=False))
    assert caught.value.status_code == 409
    prefix = {'same-callback': ['first', 'flush'], 'later-callback': ['first', 'middle'], 'before-chain': ['first']}[when]
    assert submitted == prefix
    assert [step.stdout for step in caught.value.results] == (prefix if when != 'before-chain' else [])


@pytest.mark.parametrize('chaining', ['implicit', 'explicit', 'suppressed'])
def test_enriching_a_closed_isolate_error_preserves_its_exception_chain(chaining, configured, api_stub):
    owner = threading.current_thread()
    first_completed = threading.Event()
    fallback = ValueError('Preparing the fallback failed.')
    cause = RuntimeError('The fallback failed separately.')
    originals = []

    def poll(_request):
        first_completed.set()
        return result(api_stub, stdout='first output')

    api_stub.routes['POST', '/v1/commands/results'] = poll
    with configured.scope as isolate:
        def check_token():
            if threading.current_thread() is owner and first_completed.is_set():
                isolate.kill()
                try:
                    raise fallback
                except ValueError:
                    try:
                        isolate.get_benchmarks()
                    except IsolateClosedError as closed:
                        originals.append(closed)
                        if chaining == 'explicit':
                            raise closed from cause
                        if chaining == 'suppressed':
                            raise closed from None
                        raise
            return False

        with pytest.raises(IsolateClosedError) as caught:
            isolate.chain('first', 'next', token=ConditionToken(check_token, suppress_exceptions=False))

    original, = originals
    assert caught.value is not original
    assert caught.value.__context__ is original.__context__ is fallback
    assert caught.value.__cause__ is (cause if chaining == 'explicit' else None)
    assert caught.value.__suppress_context__ is (chaining != 'implicit')
    assert [step.stdout for step in caught.value.results] == ['first output']
    assert not original.results


@pytest.mark.parametrize(('operation', 'wrapper'), [
    ('chain', None), ('chain', NotSuccessfulRunError), ('install', CannotInstallDependencyError),
])
def test_consuming_a_background_error_preserves_its_original_results(operation, wrapper, configured, api_stub):
    configured.settings.retry_attempts = 1
    owner = threading.current_thread()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submissions, background, original_results = [], [], []
    prefix = PIP_INSTALL_PREFIX if operation == 'install' else ''

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if command == 'inner-next' and wrapper is None:
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if submissions[-1] == prefix + 'inner-next':
            return result(api_stub, 'isolate_failed', returncode=None, error='agent_lease_expired', stdout=submissions[-1])
        return result(api_stub, stdout=submissions[-1])

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['GET', path] = lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))

    def interruption(error):
        return error.__cause__ if wrapper else error

    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        kwargs = {'exception': bool(wrapper)} if operation == 'chain' else {}

        def check():
            if threading.current_thread() is owner and submissions == ['outer-first']:
                future = executor.submit(getattr(isolate, operation), 'inner-first', 'inner-next', **kwargs)
                background.append(future)
                original_results.extend(step.stdout for step in interruption(future.exception(timeout=2)).results)
                future.result()
            return False

        with pytest.raises(wrapper or IsolateChainInterruptedError) as caught:
            isolate.chain('outer-first', 'outer-next', token=ConditionToken(check, caching=False, suppress_exceptions=False))

    inner_results = [prefix + 'inner-first', *([prefix + 'inner-next'] if wrapper else [])]
    assert original_results == inner_results
    assert [step.stdout for step in interruption(caught.value).results] == ['outer-first', *inner_results]
    original = background[0].exception()
    assert [step.stdout for step in interruption(original).results] == inner_results
    assert caught.value.__context__ is original.__context__
    assert submissions == ['outer-first', prefix + 'inner-first', prefix + 'inner-next']
    if wrapper:
        assert caught.value.result is original.result
        assert caught.value.__cause__.__cause__ is original.__cause__.__cause__
        assert isinstance(caught.value.__cause__.__cause__, IsolateLostError)


class WorkflowStageError(NotSuccessfulRunError):
    __slots__ = ('stage_name', 'unassigned')

    def __init__(self, original, stage_name):
        super().__init__(str(original), original.result)
        self.stage_name = stage_name


class WorkflowStorageError(NotSuccessfulRunError, BlockingIOError):
    def __init__(self, original, stage_name):
        super().__init__(str(original), original.result)
        self.stage_name = stage_name
        self.errno = 5
        self.characters_written = 7


class ReadOnlyWorkflowError(WorkflowStageError):
    @property
    def args(self):
        return vars(BaseException)['args'].__get__(self)

    @property
    def __cause__(self):
        return vars(BaseException)['__cause__'].__get__(self)

    @property
    def __context__(self):
        return vars(BaseException)['__context__'].__get__(self)

    @property
    def __suppress_context__(self):
        return vars(BaseException)['__suppress_context__'].__get__(self)

    @property
    def __traceback__(self):
        return vars(BaseException)['__traceback__'].__get__(self)


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_callback_error_with_read_only_traceback_retains_its_identity(entrypoint, configured, api_stub):
    class CallbackError(ValueError):
        @property
        def __traceback__(self):
            return vars(BaseException)['__traceback__'].__get__(self)

    failure = CallbackError('User callback failed.')

    def check_token():
        raise failure

    with configured.scope as isolate:
        token = ConditionToken(check_token, suppress_exceptions=False)
        with pytest.raises(CallbackError) as caught:
            getattr(isolate, entrypoint)('never submitted', token=token)
    assert caught.value is failure
    assert not any(request.url.path.endswith('/commands') for request in api_stub.requests)


@pytest.mark.parametrize(('error_type', 'allocator_available'), [
    (WorkflowStageError, True), (WorkflowStorageError, True), (WorkflowStageError, False), (ReadOnlyWorkflowError, True),
])
def test_enriching_a_throng_error_does_not_lose_subclass_metadata(error_type, allocator_available, configured, api_stub, monkeypatch):
    owner = threading.current_thread()
    original = []
    submitted = []
    path = f'/v1/isolates/{api_stub.isolate_id}'
    if not allocator_available:
        monkeypatch.setattr(isolate_module, 'issubclass', lambda *_args: False, raising=False)

    def submit(request):
        submitted.append(json.loads(request.content)['command'])
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'queued_deadline': '2099-01-01T00:00:00Z',
        })

    def poll(_request):
        if submitted == ['first']:
            return result(api_stub, stdout='first result')
        return result(api_stub, 'isolate_failed', returncode=None, error='agent_lease_expired', stdout='failed result')

    api_stub.routes.update({
        ('POST', f'{path}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', path): lambda _: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired')),
    })
    with configured.scope as isolate:
        def check():
            if threading.current_thread() is owner and submitted == ['first']:
                try:
                    isolate.run('fallback', exception=True)
                except NotSuccessfulRunError as wrapped:
                    failure = error_type(wrapped, 'publish')
                    original.append(failure)
                    raise failure from wrapped.__cause__
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(error_type) as caught:
            isolate.chain('first', 'never submitted', token=token)

    assert caught.value.result is original[0].result
    assert caught.value.args == original[0].args
    assert caught.value.stage_name == 'publish'
    assert not hasattr(caught.value, 'unassigned')
    if error_type is WorkflowStorageError:
        assert caught.value.errno == 5
        assert caught.value.characters_written == 7
    assert caught.value.__suppress_context__ is True
    interruption = caught.value.__cause__
    assert isinstance(interruption, IsolateChainInterruptedError)
    assert isinstance(interruption.__cause__, IsolateLostError)
    assert [step.stdout for step in interruption.results] == (['first result', 'failed result'] if allocator_available else ['failed result'])
    assert (caught.value is not original[0]) is allocator_available


@pytest.mark.parametrize('already_closing', [True, False])
def test_chain_token_callback_can_wait_for_kill(already_closing, configured, api_stub):
    closing, deleting, release_delete = (threading.Event() for _ in range(3))

    def delete(_request):
        deleting.set()
        assert release_delete.wait(3)
        return httpx.Response(202)

    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = delete
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def close():
            assert closing.wait(3)
            isolate.kill()

        closure = executor.submit(close)
        try:
            if already_closing:
                closing.set()
                assert deleting.wait(2)

            def cancelled():
                closing.set()
                release_delete.set()
                closure.result(timeout=2)
                return True

            output, = isolate.chain('never submitted', token=ConditionToken(cancelled, suppress_exceptions=False))
            assert not output.success
        finally:
            closing.set()
            release_delete.set()
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)


@pytest.mark.parametrize('reader', ['get_benchmarks', 'read'])
@pytest.mark.parametrize('suppress_exceptions', [False, True])
def test_chain_token_callback_can_wait_for_an_independent_read(reader, suppress_exceptions, configured, api_stub):
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def cancelled():
            executor.submit(getattr(isolate, reader)).result(timeout=2)
            return True

        output, = isolate.chain('never submitted', token=ConditionToken(cancelled, suppress_exceptions=suppress_exceptions))
        assert not output.success
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)


@pytest.mark.parametrize('interrupt', [KeyboardInterrupt, APIError])
def test_interrupt_while_resuming_a_chain_preserves_independent_work(interrupt, configured, api_stub, monkeypatch):
    observe, entered, release = (threading.Event() for _ in range(3))
    owner = threading.current_thread()
    interruption = interrupt('Interrupted while reacquiring the operation lock.')

    def benchmarks(_request):
        entered.set()
        assert release.wait(2)
        return httpx.Response(200, json=[])

    api_stub.routes['GET', f'/v1/computers/{api_stub.computer_id}/benchmark-results'] = benchmarks
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        lock = isolate._operations

        class InterruptedLock:
            def __enter__(self):
                return lock.__enter__()

            def __exit__(self, *exc_info):
                return lock.__exit__(*exc_info)

            def release(self):
                lock.release()

            def acquire(self):
                if threading.current_thread() is owner and observe.is_set():
                    assert entered.is_set()
                    raise interruption
                return lock.acquire()

        monkeypatch.setattr(isolate, '_operations', InterruptedLock())

        def read_benchmarks():
            assert observe.wait(2)
            return isolate.get_benchmarks()

        observation = executor.submit(read_benchmarks)

        def check_token():
            observe.set()
            assert entered.wait(2)
            return False

        try:
            with pytest.raises(interrupt) as caught:
                isolate.chain('never submitted', token=ConditionToken(check_token, suppress_exceptions=False))
            assert caught.value is interruption
        finally:
            release.set()
        assert observation.result(timeout=2).single_core is None
        monkeypatch.setattr(isolate, '_operations', lock)
        assert isolate.chain('still usable')[0].success
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == ['still usable']


@pytest.mark.parametrize('phase', ['initial-acquire', 'callback-release', 'callback-acquire'])
def test_interruption_after_transferring_the_operation_lock_keeps_it_usable(phase, configured, monkeypatch):
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        lock = isolate._operations
        interruption = KeyboardInterrupt()

        class InterruptedLock:
            acquisitions = 0
            interrupted = False

            def acquire(self):
                lock.acquire()
                self.acquisitions += 1
                if (phase, self.acquisitions) in (('initial-acquire', 1), ('callback-acquire', 2)):
                    raise interruption

            def release(self):
                lock.release()
                if phase == 'callback-release' and not self.interrupted:
                    self.interrupted = True
                    raise interruption

        with monkeypatch.context() as patch:
            patch.setattr(isolate, '_operations', InterruptedLock())
            try:
                with pytest.raises(KeyboardInterrupt) as caught:
                    isolate.chain('never submitted')
                assert caught.value is interruption
                observation = executor.submit(isolate.get_benchmarks)
                assert observation.result(timeout=2).single_core is None
            finally:
                with suppress(RuntimeError):
                    lock.release()


def test_retirement_does_not_wait_for_a_worker_callback_read(configured, api_stub):
    evaluating, begin_read, reading, finished, timing_out = (threading.Event() for _ in range(5))
    owner = threading.current_thread()
    configured.settings.retry_attempts = 1

    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def check_token():
            if threading.current_thread() is owner:
                return False
            evaluating.set()
            assert begin_read.wait(2)
            observation = executor.submit(isolate.get_benchmarks)
            reading.set()
            try:
                observation.result(timeout=2)
            except FutureTimeoutError:
                timing_out.set()
            except MutacompError:
                pass
            finally:
                finished.set()
            return True

        def submit(request):
            if json.loads(request.content)['command'] == 'second':
                begin_read.set()
                assert reading.wait(2)
                raise httpx.ConnectError('The command was never sent.', request=request)
            return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

        def poll(_request):
            assert evaluating.wait(2)
            return result(api_stub)

        api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/commands'] = submit
        api_stub.routes['POST', '/v1/commands/results'] = poll
        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        try:
            assert isolate.run('first', token=token).success
            with pytest.raises(ServerUnavailableError):
                isolate.run('second')
        finally:
            begin_read.set()
        assert finished.wait(2)
        assert not timing_out.is_set()
    assert not any(request.url.path.endswith('/commands/cancel') for request in api_stub.requests)


def test_install_keeps_the_isolate_reserved_until_all_dependencies_are_ready(configured, api_stub):
    owner = threading.current_thread()
    first_finished, observer_finished = threading.Event(), threading.Event()
    packages = (pip_install('first'), pip_install('second'))
    commands = []

    def submit(request):
        commands.append(json.loads(request.content)['command'])
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if commands[-1] == packages[0]:
            first_finished.set()
        if commands[-1] == 'needs both packages':
            ready = packages[1] in commands
            observer_finished.set()
            return result(api_stub, success=ready, returncode=int(not ready))
        return result(api_stub)

    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        observer = None

        def check_token():
            nonlocal observer
            if threading.current_thread() is owner and first_finished.is_set() and observer is None:
                observer = executor.submit(isolate.run, 'needs both packages')
                observer_finished.wait(0.4)
            return False

        isolate.install('first', 'second', token=ConditionToken(check_token, suppress_exceptions=False))
        assert observer is not None
        assert observer.result(timeout=2).success
    assert commands == [*packages, 'needs both packages']


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_terminal_result_releases_the_operation_before_constructing_a_caller_error(entrypoint, configured, api_stub):
    constructing, closed = threading.Event(), threading.Event()

    class CommandError(Exception):
        def __init__(self, message):
            constructing.set()
            assert closed.wait(2)
            super().__init__(message)

    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, success=False, returncode=1)
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def close():
            assert constructing.wait(3)
            isolate.kill()
            closed.set()

        closure = executor.submit(close)
        commands = ('work',) if entrypoint == 'run' else ('work', 'never submitted')
        with pytest.raises(CommandError):
            getattr(isolate, entrypoint)(*commands, exception=CommandError)
        closure.result(timeout=2)
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_a_caller_supplied_unsuccessful_run_error_preserves_its_own_result(entrypoint, configured, api_stub):
    supplied_result = SimpleNamespace(success=False, stdout='caller output')
    error = NotSuccessfulRunError('Caller policy', supplied_result)
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(
        api_stub, 'isolate_failed', error='agent_lease_expired', returncode=None, stdout='actual output',
    )
    invoke = configured.run if entrypoint == 'run' else configured.chain
    with pytest.raises(NotSuccessfulRunError) as caught:
        invoke('work', exception=error, state=b'state', infrastructure_retries=1)
    assert caught.value is error
    assert caught.value.result is supplied_result
    assert caught.value.__cause__ is None


def test_a_token_error_without_a_command_result_keeps_the_original_error(configured):
    error = NotSuccessfulRunError('Failure in a caller-supplied token.', None)

    def check():
        raise error

    with configured.scope(state=b'state') as isolate, pytest.raises(NotSuccessfulRunError) as caught:
        isolate.run('never submitted', token=ConditionToken(check, suppress_exceptions=False), exception=True)
    assert caught.value is error


@pytest.mark.parametrize(('body_available', 'worker_failed'), [(False, True), (True, True), (True, False)])
@pytest.mark.parametrize('host_lost', [False, True])
def test_unavailable_cleanup_preserves_confirmed_terminal_outcome_on_host_loss(body_available, worker_failed, host_lost, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02 if worker_failed else 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    confirming = threading.Event()
    terminal = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None}
    polls = []

    def renew(_request):
        if confirming.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub))

    def terminal_available():
        if worker_failed:
            confirming.set()
            assert tracked_leases[0].stop.wait(2)

    def poll(request):
        polls.extend(json.loads(request.content)['ids'])
        if body_available:
            terminal_available()
            return result(api_stub, stdout='saved output')
        return httpx.Response(503)

    def statuses(_request):
        terminal_available()
        return httpx.Response(200, json=[terminal])

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(
        api_stub, 'failed' if host_lost else 'ready', error='agent_lease_expired' if host_lost else None,
    ))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(504)
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    if not host_lost:
        with pytest.raises(ServerUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert caught.value.status_code == 504
    elif body_available:
        assert configured.run('work', state=b'state', infrastructure_retries=1).stdout == 'saved output'
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        assert type(caught.value.__cause__) is IsolateLostError
    assert polls == [api_stub.command_id] * (1 if body_available else 2)
    assert len(tracked_leases) == 1
    assert sum((r.method, r.url.path) == ('GET', path) for r in api_stub.requests) == (2 if not host_lost and not body_available else 1)
    assert all(client.is_closed for client in api_stub.clients)


def test_healthy_terminal_receipt_keeps_transport_retries_for_the_original_result(configured, api_stub):
    configured.settings.retry_attempts = 2
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submissions = []
    polls = []

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        if len(submissions) == 1:
            raise httpx.ReadError('The command acknowledgement was lost.', request=request)
        return httpx.Response(202, json={'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed'})

    def poll(request):
        polls.extend(json.loads(request.content)['ids'])
        return httpx.Response(503) if len(polls) == 1 else result(api_stub, stdout='saved result')

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    assert configured.run('work', state=b'state', infrastructure_retries=1).stdout == 'saved result'
    assert len(submissions) == 2
    assert submissions[0] == submissions[1]
    assert polls == [api_stub.command_id, api_stub.command_id]
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


def test_interrupting_a_terminal_result_read_keeps_the_isolate_available(configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(202, json={
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed',
    })
    with configured.scope(state=b'state') as isolate:
        def interrupt(_request):
            raise KeyboardInterrupt

        api_stub.routes['POST', '/v1/commands/results'] = interrupt
        with pytest.raises(KeyboardInterrupt):
            isolate.run('first')
        api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub)
        assert isolate.run('next').success
    assert not any(r.url.path == '/v1/commands/cancel' for r in api_stub.requests)


@pytest.mark.parametrize('confirmed', [False, True])
def test_neutral_worker_failure_checks_completed_command_for_an_expiry_link(confirmed, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling = threading.Event()
    statuses = []

    def renew(_request):
        if polling.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(_request):
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        return result(api_stub, stdout='saved prefix')

    def command_status(request):
        statuses.extend(json.loads(request.content)['ids'])
        return httpx.Response(200, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': 'isolate_expired',
        }]) if confirmed else httpx.Response(503)

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = command_status
    if confirmed:
        output, = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
        assert output.stdout == 'saved prefix'
        assert isinstance(tracked_leases[0].loss, IsolateLeaseExpiredError)
    else:
        with pytest.raises(ServerUnavailableError):
            configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
        assert tracked_leases[0].loss is None
    assert statuses == [api_stub.command_id]
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize(('response', 'expected', 'proof', 'entrypoint'), [
    *[(response, expected, proof, 'chain') for response, expected in (('server-limit', APIError), ('client-limit', ProtocolError))
      for proof in (None, 'command-status', 'command-detail', 'isolate-state')],
    *[(response, expected, 'cleanup', entrypoint) for response, expected in (
        ('server-limit', APIError), ('client-limit', ProtocolError), ('read-denied', PermissionDeniedError), ('admission-limit', ProtocolError),
    ) for entrypoint in ('chain', 'prepare', 'pool')],
    ('read-denied', PermissionDeniedError, None, 'chain'),
])
def test_command_http_failure_keeps_the_completed_prefix(response, expected, proof, entrypoint, configured, api_stub, tracked_leases):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.max_response_bytes = 1024
    configured.settings.renew_interval = 0.02
    if entrypoint == 'prepare':
        configured.prepare = ['first']
    second_command = 'x' * 2048 if response == 'admission-limit' else 'second'
    first_id, second_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'
    checking_second = threading.Event()

    def renew(_request):
        if checking_second.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub))

    def submit(request):
        command = json.loads(request.content)['command']
        receipt = {
            'id': first_id if command == 'first' else second_id, 'isolate_id': api_stub.isolate_id,
            'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        }
        return httpx.Response(202, json={**receipt, 'command': command})

    def poll(request):
        if json.loads(request.content)['ids'] == [first_id]:
            return result(api_stub, stdout='saved first step')
        if proof == 'isolate-state':
            checking_second.set()
            assert tracked_leases[0].stop.wait(2)
        if response == 'server-limit':
            return httpx.Response(422, json={'detail': 'Result batch exceeds response size limit'})
        if response == 'read-denied':
            return httpx.Response(403, json={'detail': 'Token lacks required scope'})
        return result(SimpleNamespace(command_id=second_id), stdout='out' * 1024)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
    if proof == 'cleanup':
        api_stub.routes['GET', path] = lambda _request: httpx.Response(503)
        api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired'))
    if proof in ('command-status', 'command-detail'):
        def delete(request):
            assert request.headers.get('Connection') == 'close'
            return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='failure ' * 1024))

        api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    status = {
        'id': second_id, 'isolate_id': api_stub.isolate_id,
        'status': 'isolate_failed' if proof in ('command-status', 'command-detail') else 'completed', 'cancel_reason': None,
    }
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503) if proof in ('command-detail', 'cleanup') else httpx.Response(200, json=[status])
    if proof == 'command-detail':
        api_stub.routes['GET', f'/v1/commands/{second_id}'] = lambda _request: httpx.Response(200, json=status)
    diagnosed = proof not in (None, 'cleanup')
    if entrypoint == 'pool':
        pool = configured.pool(size=1, reuse=False, state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(['first', second_command])
        finally:
            pool.kill()
        error = future.exception
    else:
        invoke, commands = (configured.run, (second_command,)) if entrypoint == 'prepare' else (configured.chain, ('first', second_command))
        with pytest.raises(IsolateChainInterruptedError if diagnosed else expected) as caught:
            invoke(*commands, state=b'state', infrastructure_retries=1)
        error = caught.value
    assert type(error) is (IsolateChainInterruptedError if diagnosed else expected)
    assert [step.stdout for step in error.results] == ['saved first step']
    if diagnosed:
        assert type(error.__cause__) is expected
        assert type(error.__cause__.__cause__) is IsolateLostError
    if proof == 'cleanup':
        assert type(tracked_leases[0].loss) is IsolateLostError
    if response == 'admission-limit':
        assert not any(r.url.path == '/v1/commands/cancel' for r in api_stub.requests)
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 2
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('linked_expiry', [False, True])
@pytest.mark.parametrize('log_error', [ServerUnavailableError, PermissionDeniedError, ProtocolError])
def test_missing_logs_keep_the_completed_prefix_for_a_confirmed_terminal_loss(linked_expiry, log_error, configured, api_stub):
    configured.settings.retry_attempts = 2
    configured.settings.max_artifact_bytes = 1024
    first_id, second_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'
    idempotency_keys = []

    def submit(request):
        if json.loads(request.content)['command'] == 'first':
            return httpx.Response(202, json={'id': first_id, 'queued_deadline': LIVE_EXPIRY})
        idempotency_keys.append(request.headers['Idempotency-Key'])
        if len(idempotency_keys) == 1:
            raise httpx.ReadError('The second acknowledgement was lost.', request=request)
        return httpx.Response(202, json={
            'id': second_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed',
            'cancel_reason': 'isolate_expired' if linked_expiry else None,
        })

    def poll(request):
        if json.loads(request.content)['ids'] == [first_id]:
            return result(api_stub, stdout='saved first step')
        return result(SimpleNamespace(command_id=second_id), stdout_artifact_id=api_stub.artifact_id)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll

    def download(_request):
        if log_error is ProtocolError:
            data = b'x' * 4096
            return httpx.Response(200, content=data, headers={'X-Content-SHA256': hashlib.sha256(data).hexdigest()})
        return httpx.Response(503 if log_error is ServerUnavailableError else 403)

    api_stub.routes['GET', f'/v1/artifacts/{api_stub.artifact_id}/content'] = download
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired'))
    with pytest.raises(IsolateChainInterruptedError if linked_expiry else log_error) as caught:
        configured.chain('first', 'second', state=b'state', infrastructure_retries=1)
    assert [output.stdout for output in caught.value.results] == ['saved first step']
    if linked_expiry:
        assert isinstance(caught.value.__cause__, log_error)
        assert isinstance(caught.value.__cause__.__cause__, IsolateLeaseExpiredError)
    assert len(idempotency_keys) == 2
    assert len(set(idempotency_keys)) == 1
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize(('terminal_source', 'body_recovers'), [
    ('statuses', False), ('statuses', True), ('submission', False), ('cancel', False), ('cancel', True),
    ('emergency-cancel', False), ('emergency-cancel', True),
])
def test_terminal_status_prevents_retry_even_when_result_body_is_unavailable(terminal_source, body_recovers, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 2 if terminal_source == 'submission' else 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    lease_ends = threading.Event()
    submissions = []
    polls = []
    cancel_receipt = threading.Event()
    terminal = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None}

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        if terminal_source == 'submission':
            if len(submissions) == 1:
                lease_ends.set()
                assert tracked_leases[0].stop.wait(2)
                raise httpx.ReadError('The acknowledgement was lost.', request=request)
            return httpx.Response(202, json={**terminal, 'queued_deadline': LIVE_EXPIRY})
        deadline = PAST_EXPIRY if terminal_source == 'cancel' else LIVE_EXPIRY
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': deadline})

    def renew(_request):
        if lease_ends.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(request):
        polls.append(json.loads(request.content)['ids'])
        if terminal_source in ('statuses', 'emergency-cancel'):
            lease_ends.set()
        assert tracked_leases[0].stop.wait(2)
        if body_recovers and terminal_source == 'cancel':
            if len(polls) == 1:
                return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'running', 'result': None}])
            return result(api_stub, stdout='original output')
        if body_recovers and (cancel_receipt.is_set() if terminal_source == 'emergency-cancel' else len(polls) >= 3):
            return result(api_stub, stdout='original output')
        return httpx.Response(503)

    def cancel(_request):
        lease_ends.set()
        cancel_receipt.set()
        return httpx.Response(202, json=[terminal])

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub))
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[terminal]) if terminal_source == 'statuses' else httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    if terminal_source == 'emergency-cancel':
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(503)

    if body_recovers:
        assert configured.run('work', state=b'state', infrastructure_retries=1).stdout == 'original output'
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert len(tracked_leases) == 1
    assert len(submissions) == (2 if terminal_source == 'submission' else 1)
    assert len(set(submissions)) == 1
    assert all(ids == [api_stub.command_id] for ids in polls)
    assert sum(r.url.path == '/v1/commands/cancel' for r in api_stub.requests) == (1 if terminal_source in ('cancel', 'emergency-cancel') else 0)


@pytest.mark.parametrize(('first_result', 'discovery'), [
    ('recovered', 'cancel'), ('recovered', 'detail'), ('unavailable', 'submission'),
    ('too-large', 'submission'), ('too-large', 'status'), ('too-large', 'detail'),
    ('above-client-limit', 'status'), ('above-client-limit', 'detail'),
    ('invalid-json', 'status'), ('invalid-json', 'detail'), ('missing-terminal-body', 'status'),
])
def test_a_confirmed_terminal_outcome_keeps_a_healthy_isolate_in_the_pool(first_result, discovery, configured, api_stub):
    configured.settings.retry_attempts = 1
    completed = threading.Event()
    next_id = str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'
    terminal = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None}
    unreadable = first_result in ('above-client-limit', 'invalid-json', 'missing-terminal-body')
    recovered = first_result == 'recovered'

    def submit(request):
        command = json.loads(request.content)['command']
        if command == 'next task':
            return httpx.Response(202, json={'id': next_id, 'queued_deadline': LIVE_EXPIRY})
        if discovery != 'submission':
            return httpx.Response(202, json={**terminal, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY})
        return httpx.Response(202, json=terminal)

    def poll(request):
        if json.loads(request.content)['ids'] == [next_id]:
            return result(SimpleNamespace(command_id=next_id), stdout='next result')
        if completed.is_set():
            return result(api_stub, stdout='original result')
        if first_result == 'above-client-limit':
            return result(api_stub, stdout='x' * 3000)
        if first_result == 'invalid-json':
            return httpx.Response(200, content=b'invalid JSON')
        if first_result == 'missing-terminal-body':
            return httpx.Response(200, json=[{**terminal, 'result': None}])
        return httpx.Response(422 if first_result == 'too-large' else 503)

    def cancel(_request):
        if discovery != 'cancel':
            return httpx.Response(503)
        completed.set()
        return httpx.Response(202, json=[terminal])

    def details(_request):
        if recovered:
            completed.set()
        return httpx.Response(200, json=terminal)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: (
        httpx.Response(200, json=[terminal]) if discovery == 'status' else httpx.Response(503)
    )
    if discovery == 'detail':
        api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = details
    if first_result == 'above-client-limit':
        configured.settings.max_response_bytes = 1024
    api_stub.routes['POST', '/v1/commands/results'] = poll
    pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
    try:
        first = pool.run('work')
        second = pool.run('next task')
    finally:
        pool.kill()

    if recovered:
        assert first.exception is None
        assert first.results[0].stdout == 'original result'
    elif unreadable:
        assert type(first.exception) is ProtocolError
    else:
        assert type(first.exception) is (APIError if first_result == 'too-large' else ServerUnavailableError)
    assert second.exception is None
    assert second.results[0].stdout == 'next result'
    assert sum(r.url.path == '/v1/commands/cancel' for r in api_stub.requests) == (discovery == 'cancel')
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


def test_reuse_pool_keeps_renewing_after_a_timed_out_cancellation_has_a_result(configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.cancellation_timeout = 0.04
    configured.settings.renew_interval = 0.01
    configured.settings.poll_interval = 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    second_id = str(uuid4())
    polls = []

    def submit(request):
        first = json.loads(request.content)['command'] == 'first'
        return httpx.Response(202, json={
            'id': api_stub.command_id if first else second_id,
            'queued_deadline': PAST_EXPIRY if first else LIVE_EXPIRY,
        })

    def poll(request):
        if json.loads(request.content)['ids'] == [second_id]:
            return result(SimpleNamespace(command_id=second_id), stdout='next job')
        polls.append(request)
        if len(polls) > 1:
            return result(api_stub, 'timed_out', stdout='watchdog result')
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'running', 'result': None}])

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
    try:
        first = pool.run('first')
        second = pool.run('next task')
    finally:
        pool.kill()
    assert first.exception is None
    assert first.results[0].stdout == 'watchdog result'
    assert second.exception is None
    assert second.results[0].stdout == 'next job'
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize(('entrypoint', 'refusal', 'first_read'), [
    *[(entrypoint, refusal, 'complete') for entrypoint in ('reuse-pool', 'prepare', 'packages') for refusal in (202, 503, 'not-sent')],
    ('reuse-pool', 503, 'running'), ('reuse-pool', 503, 'unavailable'), ('run', 403, 'unresolved'),
])
def test_cancellation_request_failure_is_scoped_to_the_accepted_command(entrypoint, refusal, first_read, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    if entrypoint in ('prepare', 'packages'):
        setattr(configured, entrypoint, ['first'])
    path = f'/v1/isolates/{api_stub.isolate_id}'
    first_id, second_id = api_stub.command_id, str(uuid4())
    cancelling = threading.Event()
    polls = []

    def submit(request):
        first = json.loads(request.content)['command'] != 'second'
        return httpx.Response(202, json={
            'id': first_id if first else second_id, 'isolate_id': api_stub.isolate_id,
            'status': 'queued', 'queued_deadline': PAST_EXPIRY if first else LIVE_EXPIRY,
        })

    def cancel(request):
        cancelling.set()
        if refusal == 'not-sent':
            raise httpx.ConnectTimeout('The cancellation was never sent.', request=request)
        if refusal == 202:
            return httpx.Response(202, json=[{'id': first_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed'}])
        return httpx.Response(refusal)

    def result_for_command(request):
        if json.loads(request.content)['ids'] == [second_id]:
            return result(SimpleNamespace(command_id=second_id), stdout='second output')
        pending = tracked_leases[0].pending
        assert cancelling.wait(10)
        if pending is not None:
            assert pending.cancel_done.wait(10)
        polls.append(request)
        if first_read == 'unresolved' or (first_read == 'unavailable' and len(polls) == 1):
            return httpx.Response(503)
        if first_read == 'running' and len(polls) == 1:
            return httpx.Response(200, json=[{'id': first_id, 'status': 'running', 'result': None}])
        return result(api_stub, stdout='first output')

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = result_for_command
    if entrypoint == 'reuse-pool':
        pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
        try:
            first = pool.run('first')
            second = pool.run('second')
        finally:
            pool.kill()
        assert first.exception is None, f'{type(first.exception).__name__}: {first.exception}'
        assert [output.stdout for output in first.results] == ['first output']
        assert second.exception is None, f'{type(second.exception).__name__}: {second.exception}'
        assert [output.stdout for output in second.results] == ['second output']
    elif entrypoint == 'run':
        with pytest.raises(PermissionDeniedError):
            configured.run('first', state=b'state', infrastructure_retries=1)
    else:
        assert configured.run('second', state=b'state', infrastructure_retries=1).stdout == 'second output'
    assert cancelling.is_set()
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1
    assert sum(r.url.path == '/v1/commands/cancel' for r in api_stub.requests) == 1


def test_result_error_is_preserved_when_inflight_cancel_confirms_terminal(configured, api_stub, monkeypatch):
    token = SimpleToken()
    cancel_started = threading.Event()
    release_cancel = threading.Event()
    polls = []

    with configured.scope as isolate:
        drain = isolate._lease.drain_cancellation

        def drain_cancellation(pending, **kwargs):
            release_cancel.set()
            return drain(pending, **kwargs)

        def cancel(_request):
            cancel_started.set()
            assert release_cancel.wait(2)
            return httpx.Response(202, json=[{
                'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': 'user',
            }])

        def poll(request):
            polls.append(request)
            if len(polls) == 1:
                token.cancel()
                assert cancel_started.wait(2)
                return httpx.Response(422)
            return result(api_stub)

        monkeypatch.setattr(isolate._lease, 'drain_cancellation', drain_cancellation)
        api_stub.routes['POST', '/v1/commands/cancel'] = cancel
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
        api_stub.routes['POST', '/v1/commands/results'] = poll
        try:
            with pytest.raises(APIError) as caught:
                isolate.run('first', token=token)
            assert caught.value.status_code == 422
            assert isolate.run('second').success
        finally:
            release_cancel.set()
    assert sum(r.url.path == '/v1/commands/cancel' for r in api_stub.requests) == 1


@pytest.mark.parametrize(('operation', 'receipt', 'renew_status', 'read_status'), [
    ('commands', 'completed', 403, 200), ('commands', 'completed', 403, 403), ('commands', 'completed', 401, None),
    ('commands', 'queued', 403, 200), ('commands', 'queued', 403, 403), ('commands', 'queued', 403, 'pending'),
    ('snapshots', 'pending', 403, 200), ('snapshots', 'pending', 403, 403), ('snapshots', 'pending', 403, 'pending'),
])
def test_accepted_operation_distinguishes_execute_permission_from_result_access(operation, receipt, renew_status, read_status, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submitted = threading.Event()
    if operation == 'commands':
        route = ('POST', '/v1/commands/results')
        operation_id = api_stub.command_id
    else:
        route = ('GET', f'/v1/operations/{api_stub.operation_id}')
        operation_id = api_stub.operation_id

    def renew(_request):
        return httpx.Response(renew_status) if submitted.is_set() else httpx.Response(200, json=isolate_payload(api_stub))

    def submit(_request):
        submitted.set()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(202, json={
            'id': operation_id, 'isolate_id': api_stub.isolate_id, 'status': receipt, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if read_status not in (200, 'pending'):
            return httpx.Response(403)
        if operation == 'commands':
            if read_status == 200:
                return result(api_stub)
            return httpx.Response(200, json=[{'id': operation_id, 'status': 'running', 'result': None}])
        return httpx.Response(200, json={
            'id': operation_id, 'status': 'completed' if read_status == 200 else 'accepted', 'artifact_id': api_stub.artifact_id,
        })

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/{operation}'] = submit
    api_stub.routes[route] = poll
    with configured.scope as isolate:
        fetch = (lambda: isolate.run('work').stdout) if operation == 'commands' else isolate.read
        if read_status == 200:
            assert fetch() == ('out' if operation == 'commands' else api_stub.content)
        else:
            with pytest.raises(InvalidTokenError if renew_status == 401 else PermissionDeniedError):
                fetch()
    assert sum((r.method, r.url.path) == route for r in api_stub.requests) == (read_status is not None)
    assert not any(r.url.path == '/v1/commands/cancel' for r in api_stub.requests)


@pytest.mark.parametrize('terminal', ['completed', 'obsolete'])
def test_replayed_snapshot_receipt_preserves_the_terminal_outcome(terminal, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submissions = []

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        if len(submissions) == 1:
            raise httpx.ReadError('The acknowledgement was lost.', request=request)
        return httpx.Response(202, json={
            'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot',
            'status': terminal, 'artifact_id': api_stub.artifact_id, 'error': 'agent_lease_expired',
        })

    api_stub.routes['POST', f'{path}/snapshots'] = submit
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = lambda _request: httpx.Response(503)
    with configured.scope as isolate:
        if terminal == 'completed':
            assert isolate.read() == api_stub.content
        else:
            with pytest.raises(IsolateLostError):
                isolate.read()
            assert type(isolate._lease.loss) is IsolateLostError
    assert len(submissions) == 2
    assert len(set(submissions)) == 1
    assert not any(r.url.path.startswith('/v1/operations/') for r in api_stub.requests)


@pytest.mark.parametrize('source', ['submission', 'cancel'])
def test_addressed_pending_cancellation_receipt_proves_expiry(source, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.cancellation_timeout = 0.04
    path = f'/v1/isolates/{api_stub.isolate_id}'
    original_expiry = '2026-12-08T12:00:20.350Z'
    renewed_expiry = '2026-12-08T12:00:30Z'
    pending = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancel_requested', 'cancel_reason': 'isolate_expired'}
    receipt = {**pending, 'queued_deadline': PAST_EXPIRY} if source == 'submission' else {'id': api_stub.command_id, 'queued_deadline': PAST_EXPIRY}

    def poll(_request):
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'cancel_requested', 'result': None}])

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, expires_at=original_expiry))
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(202, json=receipt)
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying', expires_at=renewed_expiry))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, 'destroying', expires_at=renewed_expiry))
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(202, json=[pending])
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/results'] = poll
    with configured.scope as isolate, pytest.raises(IsolateUnavailableError) as caught:
        isolate.run('work')
    assert type(caught.value) is IsolateUnavailableError
    assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert type(tracked_leases[0].loss) is IsolateLeaseExpiredError


@pytest.mark.parametrize(('receipt_timing', 'remote_status'), [
    ('results', 'cancel_requested'), ('statuses', 'completed'), ('drain', 'completed'),
    ('drain-ordinary', 'completed'), ('drain-loss', 'completed'), ('drain-result', 'completed'),
])
def test_final_poll_uses_evidence_received_during_results_or_status_lookup(receipt_timing, remote_status, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    cancel_started = threading.Event()
    release_cancel = threading.Event()
    cancel_observed = threading.Event()
    polls = []
    token = SimpleToken()

    with configured.scope as isolate:
        observe = isolate._lease.observe_command_status
        drain = isolate._lease.drain_cancellation

        def record(pending, status):
            loss = observe(pending, status)
            if threading.current_thread() is isolate._lease.thread:
                cancel_observed.set()
            return loss

        def release_receipt():
            release_cancel.set()
            assert cancel_observed.wait(2)

        def drain_worker(pending, **kwargs):
            release_cancel.set()
            assert pending.cancel_done.wait(2)
            return drain(pending, **kwargs)

        def cancel(_request):
            if threading.current_thread() is isolate._lease.thread:
                cancel_started.set()
                assert release_cancel.wait(2)
            elif receipt_timing.startswith('drain'):
                return httpx.Response(503)
            status = 'cancel_requested' if receipt_timing == 'drain-result' else remote_status
            return httpx.Response(202, json=[{
                'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': status, 'cancel_reason': 'isolate_expired',
            }])

        def poll(request):
            polls.append(request.content)
            if len(polls) == 1:
                token.cancel()
                assert cancel_started.wait(2)
                with isolate._lease.lock:
                    isolate._lease.pending.cancel_deadline = 0.0
            elif receipt_timing == 'results':
                release_receipt()
            elif len(polls) > 2:
                return result(api_stub, stdout='finished while checking cancellation')
            return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'cancel_requested', 'result': None}])

        def status(_request):
            if receipt_timing in ('drain', 'drain-loss', 'drain-result'):
                reason = 'isolate_deleted' if receipt_timing == 'drain-loss' else 'isolate_expired'
                return httpx.Response(200, json=[{
                    'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancel_requested', 'cancel_reason': reason,
                }])
            if receipt_timing == 'statuses':
                release_receipt()
            return httpx.Response(503)

        monkeypatch.setattr(isolate._lease, 'observe_command_status', record)
        monkeypatch.setattr(isolate._lease, 'drain_cancellation', drain_worker if receipt_timing.startswith('drain') else drain)
        api_stub.routes['POST', '/v1/commands/cancel'] = cancel
        api_stub.routes['POST', '/v1/commands/results'] = poll
        api_stub.routes['POST', '/v1/commands/statuses'] = status
        if remote_status == 'completed':
            assert isolate.run('work', token=token).stdout == 'finished while checking cancellation'
        else:
            api_stub.routes['GET', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
            with pytest.raises(IsolateUnavailableError) as caught:
                isolate.run('work', token=token)
            assert type(caught.value) is IsolateUnavailableError
            assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
            assert type(isolate._lease.loss) is IsolateLeaseExpiredError
    assert len(polls) == (4 if receipt_timing == 'results' and remote_status == 'cancel_requested' else 3)


@pytest.mark.parametrize(('outcome', 'reason'), [
    ('command', 'agent_lease_expired'),
    ('command', 'run_timeout'),
    ('pending', 'agent_lease_expired'),
    ('poll-error', 'agent_lease_expired'),
    ('poll-error', 'lease_expired'),
    ('poll-error', 'run_timeout'),
    ('poll-invalid', 'run_timeout'),
    ('snapshot', 'agent_lease_expired'),
    ('snapshot-pending', 'agent_lease_expired'),
    ('snapshot-obsolete', 'agent_lease_expired'),
    ('snapshot-poll-error', 'agent_lease_expired'),
])
def test_confirmed_host_loss_checks_an_accepted_operation_by_its_original_id(outcome, reason, configured, api_stub, tracked_leases):
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    request_started = threading.Event()
    snapshot = outcome.startswith('snapshot')
    poll_route = ('GET', f'/v1/operations/{api_stub.operation_id}') if snapshot else ('POST', '/v1/commands/results')
    polls = []

    def renew(_request):
        if request_started.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(request):
        polls.append(request)
        if len(polls) == 1:
            request_started.set()
            assert tracked_leases[0].stop.wait(2)
        else:
            last_error = {'poll-error': 503, 'poll-invalid': 422, 'snapshot-poll-error': 503}.get(outcome)
            if last_error is not None:
                return httpx.Response(last_error)
            if outcome == 'command':
                return result(api_stub, 'isolate_failed', returncode=None, error=reason)
        if snapshot:
            status = 'accepted' if len(polls) == 1 else {'snapshot': 'completed', 'snapshot-obsolete': 'obsolete'}.get(outcome, 'accepted')
            return httpx.Response(200, json={'id': api_stub.operation_id, 'status': status, 'artifact_id': api_stub.artifact_id})
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'running', 'result': None}])

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error=reason))
    api_stub.routes[poll_route] = poll
    if outcome == 'snapshot':
        with configured.scope as isolate:
            assert isolate.read() == api_stub.content
    elif snapshot:
        with configured.scope as isolate, pytest.raises(IsolateLostError):
            isolate.read()
    elif outcome == 'command':
        output = configured.run('work', state=b'state', infrastructure_retries=1)
        assert output.status == 'isolate_failed'
        assert output.error == reason
    elif outcome == 'poll-invalid':
        with pytest.raises(APIError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert caught.value.status_code == 422
    else:
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is IsolateUnavailableError
        assert type(caught.value.__cause__) is IsolateLostError
    assert len(polls) == 2
    assert all(r.content == polls[0].content for r in polls)
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == (0 if snapshot else 1)


@pytest.mark.parametrize(('renew_status', 'first_poll_status', 'final_result'), [
    (200, 200, 'completed'),
    (200, 200, 'running'),
    (200, 200, 'unavailable'),
    (503, 503, 'completed'),
    (503, 422, None),
    (403, 200, None),
    (None, 503, None),
])
def test_polling_an_accepted_command_after_a_worker_error(renew_status, first_poll_status, final_result, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    first_poll = threading.Event()
    polls = []

    def renew(_request):
        if not first_poll.is_set() or renew_status is None:
            return httpx.Response(200, json=isolate_payload(api_stub))
        if renew_status == 200:
            return httpx.Response(200, json=isolate_payload(api_stub, id=None))
        return httpx.Response(renew_status)

    def poll(request):
        polls.append(request.content)
        if len(polls) == 1:
            first_poll.set()
            if renew_status is not None:
                assert tracked_leases[0].stop.wait(2)
            if first_poll_status != 200:
                return httpx.Response(first_poll_status)
        elif final_result == 'completed':
            return result(api_stub, stdout='finished command')
        elif final_result == 'unavailable':
            return httpx.Response(503)
        return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': 'running', 'result': None}])

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', '/v1/commands/results'] = poll
    if final_result == 'completed':
        output = configured.run('work', state=b'state', infrastructure_retries=1)
        assert output.stdout == 'finished command'
        assert not any(r.url.path == '/v1/commands/cancel' for r in api_stub.requests)
    else:
        failure = {200: ProtocolError, 503: APIError, 403: PermissionDeniedError, None: ServerUnavailableError}[renew_status]
        with pytest.raises(failure) as caught:
            configured.run('work', state=b'state', infrastructure_retries=1)
        assert type(caught.value) is failure
        if first_poll_status == 422:
            assert caught.value.status_code == 422
        if final_result == 'unavailable':
            assert isinstance(caught.value.__cause__, ServerUnavailableError)
    assert len(polls) == (1 if final_result is None and renew_status != 403 else 2)
    assert polls == [polls[0]] * len(polls)
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


def test_cancellation_result_polling_uses_the_configured_interval(configured, api_stub):
    """A cancellation deadline must cap waits without collapsing them to the polling floor."""
    configured.settings.poll_interval = 0.5
    configured.settings.cancellation_timeout = 1.0
    configured.settings.retry_attempts = 1
    token = SimpleToken()
    polls = []
    isolate_id = api_stub.isolate_id
    command_id = api_stub.command_id
    path = f'/v1/isolates/{isolate_id}/commands'
    api_stub.routes['POST', path] = lambda _request: httpx.Response(202, json={
        'id': command_id, 'isolate_id': isolate_id, 'queued_deadline': LIVE_EXPIRY,
    })

    def results(_request):
        polls.append(command_id)
        token.cancel()
        return httpx.Response(200, json=[{
            'id': command_id, 'isolate_id': isolate_id, 'status': 'running', 'cancel_reason': None,
        }])

    api_stub.routes['POST', '/v1/commands/results'] = results
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(202, json=[{
        'id': command_id, 'isolate_id': isolate_id, 'status': 'cancel_requested',
    }])
    with configured.scope as isolate, pytest.raises(CancellationTimeoutError):
        isolate.run('work', token=token)
    assert polls
    assert len(polls) <= 6


@pytest.mark.parametrize(('source', 'transport_error'), [
    ('local', None), ('overlapping-user-request', None), ('external-at-acceptance', None), ('external-in-details', None),
    ('unsent', httpx.ConnectTimeout), ('unsent', httpx.ConnectError), ('unsent', httpx.PoolTimeout), ('forbidden', None),
])
def test_token_attribution_uses_cancellation_evidence(source, transport_error, configured, api_stub):
    configured.settings.retry_attempts = 2 if source == 'external-at-acceptance' else 1
    token = SimpleToken()
    submitted = []
    cancelling = threading.Event()
    identity = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id}
    path = f'/v1/isolates/{api_stub.isolate_id}/commands'

    def submit(request):
        submitted.append(request.headers['Idempotency-Key'])
        if source == 'external-at-acceptance':
            if len(submitted) == 1:
                raise httpx.ReadError('The first acknowledgement was lost.', request=request)
            return httpx.Response(202, json={**identity, 'queued_deadline': LIVE_EXPIRY, 'status': 'cancel_requested', 'cancel_reason': 'user'})
        return httpx.Response(202, json={**identity, 'queued_deadline': LIVE_EXPIRY, 'status': 'queued'})

    def poll(_request):
        if source == 'external-in-details':
            threading.Event().wait(0.35)
        token.cancel()
        assert cancelling.wait(5)
        return result(api_stub, 'cancelled', returncode=None, error='user')

    def cancel(request):
        cancelling.set()
        if transport_error is not None:
            raise transport_error('The cancellation was never sent.', request=request)
        if source == 'forbidden':
            return httpx.Response(403)
        if source == 'overlapping-user-request':
            return httpx.Response(202, headers={'Date': SERVER_DATE}, json=[status])
        return httpx.Response(202, json=[{**identity, 'status': 'cancel_requested', 'cancel_reason': 'user'}])

    status = {**identity, 'status': 'cancelled', 'cancel_reason': 'user'}
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
    api_stub.routes['POST', path] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: (
        httpx.Response(503) if source in ('unsent', 'forbidden') else httpx.Response(200, json=[status])
    )
    if source == 'external-in-details':
        api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _request: httpx.Response(
            200, headers={'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'}, json={**status, 'cancel_requested_at': '2026-12-08T12:00:20.800Z'},
        )
    with configured.scope(state=b'state') as isolate:
        output = isolate.run('work', token=token)
    assert output.status == 'cancelled'
    assert output.killed_by_token is (source in ('local', 'overlapping-user-request'))
    assert len(set(submitted)) == 1


@pytest.mark.parametrize('evidence', [
    'confirmed', 'earlier-user', 'unavailable', 'not-sent', 'forbidden',
    'retrying-not-sent', 'retrying-maybe-sent', 'retrying-during-status',
])
def test_cancelled_result_uses_status_while_the_cancel_response_is_pending(evidence, configured, api_stub, monkeypatch):
    retrying = evidence.startswith('retrying-')
    configured.settings.cancellation_timeout = 0.025
    configured.settings.retry_attempts = 2 if retrying else 1
    token = SimpleToken()
    contacting, release_cancel = threading.Event(), threading.Event()
    allow_retry, retry_sent = threading.Event(), threading.Event()
    status = {
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'user',
    }

    def backoff(_delay):
        contacting.set()
        assert allow_retry.wait(5)

    def cancel(request):
        if retrying and not contacting.is_set():
            fault = httpx.ReadError if evidence == 'retrying-maybe-sent' else httpx.ConnectTimeout
            raise fault('The first cancellation attempt failed.', request=request)
        if retrying:
            retry_sent.set()
        contacting.set()
        if evidence == 'not-sent':
            raise httpx.ConnectTimeout('The cancellation did not connect.', request=request)
        if evidence == 'forbidden':
            return httpx.Response(403)
        assert release_cancel.wait(5)
        return httpx.Response(202, json=[status])

    def poll(_request):
        token.cancel()
        assert contacting.wait(3)
        return result(api_stub, 'cancelled', returncode=None, error='user')

    def statuses(_request):
        if evidence == 'retrying-during-status':
            allow_retry.set()
            assert retry_sent.wait(3)
        return httpx.Response(503 if evidence == 'unavailable' else 200, json=[status])

    if retrying:
        monkeypatch.setattr(api_module, 'time', SimpleNamespace(perf_counter=perf_counter, sleep=backoff))
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    if evidence == 'earlier-user':
        api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _request: httpx.Response(200, json={
            **status, 'cancel_requested_at': '2026-12-08T12:00:18Z',
        })
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        running = executor.submit(isolate.run, 'work', token=token)
        try:
            output = running.result(timeout=2)
            assert output.status == 'cancelled'
            assert output.killed_by_token is (evidence in ('confirmed', 'retrying-maybe-sent'))
        finally:
            allow_retry.set()
            release_cancel.set()


def test_a_diagnostic_abort_does_not_inherit_the_token_attribution(configured, api_stub):
    configured.settings.retry_attempts = 1
    token = SimpleToken()
    first_cancel = threading.Event()
    aborted = threading.Event()

    def poll(_request):
        if aborted.is_set():
            return result(api_stub, 'cancelled', returncode=None, error='user')
        token.cancel()
        assert first_cancel.wait(2)
        return httpx.Response(503)

    def cancel(request):
        if not first_cancel.is_set():
            first_cancel.set()
            raise httpx.ConnectTimeout('The token cancellation was never sent.', request=request)
        aborted.set()
        return httpx.Response(202, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'user',
        }])

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    output = configured.run('work', token=token, state=b'state', infrastructure_retries=1)
    assert output.status == 'cancelled'
    assert not output.killed_by_token
    assert aborted.is_set()
    assert sum(r.url.path == '/v1/commands/cancel' for r in api_stub.requests) == 2


@pytest.mark.parametrize('entrypoint', ['chain', 'pool', 'reuse-pool'])
@pytest.mark.parametrize(('more_results', 'source'), [
    (False, 'status'), (True, 'status'), (True, 'result'), (False, 'cancel_requested'), (True, 'completed'),
])
def test_expiry_at_a_later_step_preserves_an_externally_cancelled_prefix(entrypoint, more_results, source, configured, api_stub):
    replayed_receipt = source in ('cancel_requested', 'completed')
    configured.settings.retry_attempts = 2 if replayed_receipt else 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    expires_at = '2026-12-08T12:00:30.250Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}
    first_id, middle_id = api_stub.command_id, str(uuid4())
    submissions = []
    first_keys = []
    commands = ['first', 'middle', 'last'] if more_results else ['first', 'last']

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if command == 'last':
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is not ready'})
        if command == 'first' and replayed_receipt:
            first_keys.append(request.headers['Idempotency-Key'])
            if len(first_keys) == 1:
                raise httpx.ReadError('The submission acknowledgement was lost.', request=request)
            return httpx.Response(202, json={
                'id': first_id, 'isolate_id': api_stub.isolate_id, 'status': source, 'queued_deadline': LIVE_EXPIRY,
                'cancel_requested_at': '2026-12-08T12:00:20.200Z', 'cancel_reason': 'user',
            })
        return httpx.Response(202, json={
            'id': first_id if command == 'first' else middle_id, 'isolate_id': api_stub.isolate_id,
            'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        if json.loads(request.content)['ids'] == [first_id]:
            if replayed_receipt:
                return result(api_stub, stdout='original completion')
            return result(api_stub, 'cancelled', returncode=None, stdout='original cancellation', error='user')
        return result(SimpleNamespace(command_id=middle_id), stdout='later output')

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expires_at))
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expires_at))
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    status = {'id': first_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'user'}
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[status]) if source == 'status' else httpx.Response(503)
    if entrypoint == 'chain':
        with pytest.raises(IsolateChainInterruptedError) as caught:
            configured.chain(*commands, state=b'state', infrastructure_retries=1)
        failure = caught.value
    else:
        pool = configured.pool(size=1, reuse=entrypoint == 'reuse-pool', state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(commands)
        finally:
            pool.kill()
        assert isinstance(future.exception, IsolateChainInterruptedError)
        failure = future.exception
    expected = ['original completion' if replayed_receipt else 'original cancellation']
    if more_results:
        expected.append('later output')
    assert [step.stdout for step in failure.results] == expected
    assert failure.results[0].status == ('completed' if replayed_receipt else 'cancelled')
    assert isinstance(failure.__cause__, IsolateLeaseExpiredError)
    assert submissions == (['first', *commands] if replayed_receipt else commands)
    assert len(first_keys) == (2 if replayed_receipt else 0)
    assert len(set(first_keys)) == int(replayed_receipt)
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('reported_error', ['user', 'isolate_expired'])
def test_a_user_cancelled_command_does_not_invalidate_the_remaining_chain(reported_error, configured, api_stub):
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, 'cancelled', error=reported_error, returncode=None)
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'user',
    }])
    outputs = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert [output.error for output in outputs] == [reported_error, reported_error]
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 2


@pytest.mark.parametrize('missing_field', ['isolate_id', 'status'])
def test_unbound_cancellation_reason_does_not_mark_a_live_isolate_lost(missing_field, configured, api_stub):
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, 'cancelled', error='isolate_expired', returncode=None)
    row = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'isolate_expired'}
    del row[missing_field]
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[row])
    with configured.scope as isolate:
        assert isolate.run('work').status == 'cancelled'
        assert isolate._lease.loss is None


@pytest.mark.parametrize(('entrypoint', 'detected_by', 'policy'), [
    *[(entrypoint, detected_by, False) for entrypoint in ('manager', 'pool', 'reuse-pool') for detected_by in ('renew', 'rejection', 'renew-during-cancel')],
    ('manager', 'renew', IsolateLostError), ('manager', 'rejection', IsolateLostError),
])
def test_host_loss_does_not_replay_the_successful_chain_prefix(entrypoint, policy, detected_by, configured, api_stub, tracked_leases):  # noqa: PLR0913
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    first_poll = threading.Event()
    submissions = []

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if command == 'next':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def renew(_request):
        if detected_by in ('renew', 'renew-during-cancel') and first_poll.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(_request):
        first_poll.set()
        if detected_by in ('renew', 'renew-during-cancel'):
            assert tracked_leases[0].stop.wait(2)
        if detected_by == 'renew-during-cancel':
            return result(api_stub, 'cancelled', returncode=None, error='user', stdout='finished first')
        return result(api_stub, stdout='finished first')

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))

    if entrypoint == 'manager':
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.chain('first', 'next', exception=policy, state=b'state', infrastructure_retries=1)
        error = caught.value
    else:
        pool = configured.pool(size=1, reuse=entrypoint == 'reuse-pool', state=b'state', infrastructure_retries=1)
        try:
            future = pool.run(['first', 'next'])
        finally:
            pool.kill()
        error = future.exception
    assert isinstance(error, IsolateUnavailableError)
    assert not isinstance(error, InfrastructureError)
    assert isinstance(error.__cause__, IsolateLostError)
    assert [output.stdout for output in error.results] == ['finished first']
    assert submissions == (['first', 'next'] if detected_by == 'rejection' else ['first'])
    assert len(tracked_leases) == 1


@pytest.mark.parametrize('history_available', [False, True])
def test_confirmed_expiry_can_still_retry_a_chain_after_a_completed_step(history_available, configured, api_stub, tracked_leases):
    commands = []

    def submit(request):
        commands.append(json.loads(request.content)['command'])
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if len(commands) == 1:
            tracked_leases[0].fail(IsolateLeaseExpiredError('Confirmed expiry'))
        return result(api_stub)

    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/commands'] = submit
    api_stub.routes['GET', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    if not history_available:
        api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = lambda _request: httpx.Response(503)
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    outputs = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert len(outputs) == 2
    assert all(output.success for output in outputs)
    assert commands == ['first', 'first', 'next']


@pytest.mark.parametrize('entrypoint', ['chain', 'install'])
def test_prefix_is_preserved_when_the_next_step_discovers_linked_expiry(entrypoint, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    commands = []
    prefix = PIP_INSTALL_PREFIX if entrypoint == 'install' else ''

    def submit(request):
        command = json.loads(request.content)['command']
        commands.append(command)
        if command == prefix + 'next':
            tracked_leases[-1].fail(IsolateLeaseExpiredError('The renewal worker confirmed expiry.'))
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, stdout='saved first')
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': 'isolate_expired',
    }])
    if entrypoint == 'install':
        with configured.scope as isolate, pytest.raises(IsolateChainInterruptedError) as caught:
            isolate.install('first', 'next')
    else:
        with pytest.raises(IsolateChainInterruptedError) as caught:
            configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert [output.stdout for output in caught.value.results] == ['saved first']
    assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert len(tracked_leases) == 1
    assert commands == [prefix + 'first', prefix + 'next']


@pytest.mark.parametrize('linked_expiry', [False, True])
def test_chain_reconciles_its_prefix_before_concurrent_cleanup_closes_http(linked_expiry, configured, api_stub, monkeypatch):
    configured.settings.renew_interval = 0.02
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub))
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    operations = isolate._operations
    chain_thread = threading.current_thread()
    second_submitted = threading.Event()
    delete_requested = threading.Event()
    http_closed = threading.Event()
    calls = []

    class ObservedOperations:
        acquire = staticmethod(operations.acquire)

        def __enter__(self):
            return operations.__enter__()

        def __exit__(self, *details):
            return operations.__exit__(*details)

        def release(self):
            operations.release()
            if threading.current_thread() is chain_thread and second_submitted.is_set():
                assert http_closed.wait(10)

    monkeypatch.setattr(isolate, '_operations', ObservedOperations())

    def submit(request):
        command = json.loads(request.content)['command']
        calls.append(command)
        if command == 'first':
            return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})
        second_submitted.set()
        # Record the expiry loss deterministically: if the lease worker's renewal rejection instead
        # fails the lease with a non-loss error, the chain would wait for a confirmation that never
        # arrives, and the 409 below must only reach a lease that already has a recorded loss.
        isolate._lease.fail(IsolateLeaseExpiredError('The API reports that the isolate lease expired.'))
        assert isolate._lease.stop.wait(10)
        assert delete_requested.wait(10)
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    def renew(_request):
        if second_submitted.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def delete(_request):
        delete_requested.set()
        return httpx.Response(404)

    def close():
        assert second_submitted.wait(10)
        assert isolate._lease.stop.wait(10)
        try:
            isolate.kill()
        finally:
            http_closed.set()

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub))
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, stdout='saved first')
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed',
        'cancel_reason': 'isolate_expired' if linked_expiry else None,
    }])
    with ThreadPoolExecutor(max_workers=1) as pool:
        cleanup = pool.submit(close)
        with pytest.raises(IsolateChainInterruptedError if linked_expiry else IsolateLeaseExpiredError) as caught:
            isolate.chain('first', 'next')
        cleanup.result(timeout=10)
    if linked_expiry:
        assert [step.stdout for step in caught.value.results] == ['saved first']
    assert calls == ['first', 'next']
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('cancel_at', [1, 2])
def test_a_locally_skipped_step_has_no_result_to_lookup_on_expiry(cancel_at, configured, api_stub, tracked_leases):
    path = f'/v1/isolates/{api_stub.isolate_id}'

    class SkipBeforeSubmission(SimpleToken):
        checks = 0

        def __bool__(self):
            self.checks += 1
            return self.checks != cancel_at and super().__bool__()

    def submit(_request):
        tracked_leases[0].fail(IsolateLeaseExpiredError('The API reports an expired lease.'))
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
    with configured.scope as isolate, pytest.raises(IsolateLeaseExpiredError):
        isolate.chain('skip', 'next', token=SkipBeforeSubmission())
    submitted = [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')]
    assert submitted == ['next']
    assert not any(r.url.path == '/v1/commands/statuses' for r in api_stub.requests)


@pytest.mark.parametrize(('supplied_instance', 'expected'), [
    (True, ServerUnavailableError), (False, IsolateUnavailableError), (False, IsolateLostError),
])
def test_independent_failure_after_a_completed_step_keeps_the_callers_exception(supplied_instance, expected, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    first = str(uuid4())
    second = str(uuid4())

    def submit(request):
        command_id = first if json.loads(request.content)['command'] == 'first' else second
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        return result(SimpleNamespace(command_id=command_id), success=command_id == first, returncode=int(command_id == second))

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    explicit = ServerUnavailableError('Caller-selected error.', 503)
    explicit._from_operation = True  # A caller can reuse an earlier API exception as its failure policy.
    with configured.scope as isolate, pytest.raises(expected) as caught:
        isolate.chain('first', 'next', exception=explicit if supplied_instance else expected)
    assert type(caught.value) is expected
    if supplied_instance:
        assert caught.value is explicit
        assert not explicit.results
    assert not any(r.url.path == '/v1/commands/statuses' for r in api_stub.requests)


def test_chain_keeps_prefix_if_expiry_cannot_retry_a_known_terminal_command(configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    first_id, second_id = api_stub.command_id, str(uuid4())
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        command = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': first_id if command == 'first' else second_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        if json.loads(request.content)['ids'] == [first_id]:
            return result(api_stub, stdout='finished first')
        tracked_leases[0].fail(IsolateLeaseExpiredError('Confirmed expiry'))
        return httpx.Response(503)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': second_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None,
    }])
    with pytest.raises(IsolateChainInterruptedError) as caught:
        configured.chain('first', 'second', state=b'state', infrastructure_retries=1)
    assert [output.stdout for output in caught.value.results] == ['finished first']
    assert isinstance(caught.value.__cause__.__cause__, IsolateLeaseExpiredError)
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 2


@pytest.mark.parametrize('terminal', ['completed', 'cancelled'])
def test_cancellation_receipt_preserves_terminal_chain_result_when_status_lookup_is_down(terminal, configured, api_stub):
    configured.settings.retry_attempts = 2
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submissions = []

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        if len(submissions) == 1:
            raise httpx.ReadError('The first command acknowledgement was lost.', request=request)
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
            'status': 'cancel_requested', 'cancel_reason': 'isolate_expired',
        })

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(
        api_stub, terminal, returncode=0 if terminal == 'completed' else None, stdout='saved first',
    )
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    output, = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert output.status == terminal
    assert output.stdout == 'saved first'
    assert len(submissions) == 2
    assert len(set(submissions)) == 1
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize(('terminal', 'reason'), [('cancelled', None), ('cancelled', 'user'), ('timed_out', 'timeout')])
def test_cancelled_or_timed_out_result_of_an_expired_lease_is_preserved(terminal, reason, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1

    def poll(_request):
        tracked_leases[0].fail(IsolateLeaseExpiredError('The server confirmed expiry.'))
        return result(api_stub, terminal, returncode=None, stdout='original output')

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: (
        httpx.Response(503) if reason is None else httpx.Response(200, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': terminal, 'cancel_reason': reason,
        }])
    )
    output, = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert output.status == terminal
    assert output.stdout == 'original output'
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


def test_late_cancellation_receipt_during_log_download_preserves_the_original_chain_result(configured, api_stub, tracked_leases, monkeypatch):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    cancel_started = threading.Event()
    release_cancel = threading.Event()
    receipt_seen = threading.Event()
    observe = _Lease.observe_command_status

    def observe_status(lease, pending, status):
        loss = observe(lease, pending, status)
        if status.status == 'completed':
            receipt_seen.set()
        return loss

    def cancel(_request):
        cancel_started.set()
        assert release_cancel.wait(2)
        return httpx.Response(202, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': 'isolate_expired',
        }])

    def poll(_request):
        assert cancel_started.wait(2)
        return result(api_stub, stdout_artifact_id=api_stub.artifact_id)

    def download(_request):
        release_cancel.set()
        assert receipt_seen.wait(2)
        content = b'original log'
        return httpx.Response(200, content=content, headers={'X-Content-SHA256': hashlib.sha256(content).hexdigest()})

    monkeypatch.setattr(_Lease, 'observe_command_status', observe_status)
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(202, json={
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': PAST_EXPIRY,
    })
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['GET', f'/v1/artifacts/{api_stub.artifact_id}/content'] = download

    output, = configured.chain('first', 'next', state=b'state', infrastructure_retries=1)
    assert output.success
    assert output.stdout == 'original log'
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1


@pytest.mark.parametrize('cancel_reason', ['isolate_expired', 'timeout'])
def test_completed_prefix_is_preserved_when_the_cancellation_receipt_arrives_late(cancel_reason, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    configured.settings.command_timeout = 1
    first = api_stub.isolate_id
    path = f'/v1/isolates/{first}'
    expiry = '2026-12-08T12:01:00Z'
    cancelling, release_cancel = threading.Event(), threading.Event()
    allocations, accepted = [], []
    terminal = {'id': api_stub.command_id, 'isolate_id': first, 'status': 'completed', 'cancel_reason': cancel_reason}

    def allocate(_request):
        if allocations:
            api_stub.isolate_id = str(uuid4())
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def submit(request):
        if json.loads(request.content)['command'] == 'next':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        accepted.append(request)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json={
            'id': api_stub.command_id, 'isolate_id': first, 'queued_deadline': PAST_EXPIRY,
        })

    def cancel(_request):
        cancelling.set()
        assert release_cancel.wait(3)
        return httpx.Response(202, json=[terminal])

    def poll(_request):
        assert cancelling.wait(3)
        return result(api_stub, stdout='first output')

    diagnose = MutacompIsolate._command_result_loss

    def diagnose_before_receipt(isolate, status, error, pending):
        outcome = diagnose(isolate, status, error, pending)
        if isolate._id == first:
            assert outcome == (None, None)
            release_cancel.set()
            assert pending.cancel_done.wait(3)
        return outcome

    monkeypatch.setattr(MutacompIsolate, '_command_result_loss', diagnose_before_receipt)
    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:01:01 GMT'}, json=isolate_payload(api_stub, expires_at=expiry))
    try:
        outputs = configured.chain('work', 'next', state=b'state', infrastructure_retries=1)
    except IsolateChainInterruptedError as error:
        outputs = error.results
    assert [step.stdout for step in outputs] == ['first output']
    assert allocations == [first]
    assert len(accepted) == 1


@pytest.mark.parametrize(('status_available', 'terminal_status', 'cancel_recorded', 'lost_ack', 'later_unavailable'), [
    (False, 'completed', True, False, False), (True, 'completed', False, False, False),
    (True, 'timed_out', True, False, False), (True, 'timed_out', False, False, False),
    (False, 'timed_out', True, False, False), (False, 'completed', True, True, False),
    (True, 'completed', False, True, True), (True, 'timed_out', False, True, True),
    (True, 'completed', False, False, True),
])
def test_expiry_checks_completed_prefix_when_cancel_response_is_uncertain(status_available, terminal_status, cancel_recorded, lost_ack, later_unavailable, configured, api_stub, tracked_leases):  # noqa: PLR0913, PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.cancellation_timeout = 0.025
    configured.settings.command_timeout = 1
    expiry = '2026-12-08T12:01:00Z'
    late = {'Date': 'Tue, 08 Dec 2026 12:01:01 GMT'}
    path = f'/v1/isolates/{api_stub.isolate_id}'
    cancelling, release_cancel = threading.Event(), threading.Event()
    next_rejected, terminal_read = threading.Event(), threading.Event()
    timed_out = terminal_status == 'timed_out'
    ack_without_history = timed_out and not status_available
    status_before_result = later_unavailable and not lost_ack
    terminal = {
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': terminal_status,
        'cancel_reason': 'timeout' if timed_out else None, 'started_at': '2026-12-08T12:00:16Z',
    }

    def submit(request):
        if json.loads(request.content)['command'] == 'next':
            next_rejected.set()
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': PAST_EXPIRY,
        })

    def cancel(request):
        cancelling.set()
        if lost_ack:
            raise httpx.ReadError('The cancellation response was lost.', request=request)
        if ack_without_history:
            return httpx.Response(202, json=[terminal])
        assert release_cancel.wait(5)
        receipt = {**terminal, 'status': 'cancel_requested', 'cancel_reason': 'user'} if timed_out and cancel_recorded else terminal
        return httpx.Response(202, json=[receipt])

    def poll(_request):
        pending = tracked_leases[0].pending
        assert cancelling.wait(3)
        if status_before_result and not terminal_read.is_set():
            return httpx.Response(503)
        if lost_ack:
            assert pending is not None
            assert pending.cancel_done.wait(3)
        elif ack_without_history and pending is not None:
            assert pending.cancel_done.wait(3)
        return result(api_stub, terminal_status, stdout='original output', returncode=None if timed_out else 0)

    def statuses(_request):
        if not status_before_result or next_rejected.is_set():
            release_cancel.set()
        if (not status_available and not ack_without_history) or (later_unavailable and next_rejected.is_set()):
            return httpx.Response(503)
        terminal_read.set()
        return httpx.Response(200, json=[terminal])

    def detail(_request):
        if later_unavailable and next_rejected.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json={
            **terminal, 'timeout_seconds': 1, 'cancel_requested_at': '2026-12-08T12:00:20.125Z' if cancel_recorded else None,
        })

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    if timed_out and status_available:
        api_stub.routes['GET', f'/v1/commands/{api_stub.command_id}'] = detail
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=late, json=isolate_payload(api_stub, expires_at=expiry))
    expected = IsolateChainInterruptedError if cancel_recorded else IsolateLeaseExpiredError
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        chain = executor.submit(isolate.chain, 'work', 'next')
        try:
            with pytest.raises(expected) as caught:
                chain.result(timeout=2)
            assert [step.stdout for step in caught.value.results] == ['original output']
        finally:
            release_cancel.set()


@pytest.mark.parametrize('expiry_source', ['local-timer', 'delayed-renewal', 'previously-observed'])
def test_known_deletion_cannot_be_reclassified_as_ttl_for_an_accepted_command(expiry_source, configured, api_stub, tracked_leases, monkeypatch):
    configured.settings.retry_attempts = 2
    if expiry_source == 'delayed-renewal':
        configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    worker_captured = threading.Event()
    submitted = threading.Event()
    submissions = []
    wait = _Lease._wait

    def wait_from_timer(lease):
        if not submitted.is_set():
            return wait(lease)
        worker_captured.set()
        assert lease.stop.wait(2)
        lease.deadline = 0.0
        return False

    def renew(_request):
        if submitted.is_set():
            worker_captured.set()
            assert tracked_leases[0].stop.wait(2)
            return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(200, json=isolate_payload(api_stub))

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        if len(submissions) == 1:
            submitted.set()
            if expiry_source == 'previously-observed':
                tracked_leases[0].fail(IsolateLeaseExpiredError('The local deadline has elapsed.'))
            else:
                assert worker_captured.wait(2)
            raise httpx.ReadError('The original acknowledgement was lost.', request=request)
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
            'status': 'cancel_requested', 'cancel_reason': 'isolate_deleted',
        })

    def poll(_request):
        tracked_leases[0].thread.join(timeout=2)
        assert not tracked_leases[0].thread.is_alive()
        return httpx.Response(503)

    if expiry_source == 'local-timer':
        monkeypatch.setattr(_Lease, '_wait', wait_from_timer)
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    with pytest.raises(IsolateUnavailableError) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert type(caught.value) is IsolateUnavailableError
    assert type(caught.value.__cause__) is IsolateLostError
    assert len(tracked_leases) == 1
    assert len(submissions) == 2
    assert len(set(submissions)) == 1


@pytest.mark.parametrize(('stage', 'entrypoint', 'reason'), [
    ('prepare', 'run', 'isolate_expired'), ('packages', 'run', 'isolate_expired'), ('prepare', 'get', 'isolate_deleted'),
    ('packages', 'install', 'isolate_expired'),
    ('packages-and-prepare', 'run', 'isolate_expired'), ('packages-and-prepare', 'run', 'agent_lease_expired'),
    ('packages', 'run', 'agent_lease_expired'), ('packages', 'install', 'agent_lease_expired'),
    ('prepare', 'chain', 'agent_lease_expired'),
    ('prepare', 'chain-after-setup', 'agent_lease_expired'),
    ('prepare', 'run-after-setup', 'agent_lease_expired'), ('prepare', 'run-after-setup-delete-denied', 'agent_lease_expired'),
])
def test_terminal_setup_loss_keeps_all_results_without_replay(stage, entrypoint, reason, configured, api_stub):  # noqa: PLR0915
    if stage == 'packages-and-prepare':
        configured.packages = ['previous']
        configured.prepare = ['current', 'next']
    elif 'after-setup' in entrypoint:
        configured.prepare = ['previous']
    elif entrypoint not in ('install', 'chain'):
        setattr(configured, stage, ['previous', 'current', 'next'])
    path = f'/v1/isolates/{api_stub.isolate_id}'
    pip = PIP_INSTALL_PREFIX
    previous = 'previous' if stage == 'prepare' else pip + 'previous'
    current = pip + 'current' if stage == 'packages' else 'current'
    terminal = 'isolate_failed' if reason == 'agent_lease_expired' else 'completed'
    submissions = []
    commands = {}

    def submit(request):
        command = json.loads(request.content)['command']
        key = request.headers['Idempotency-Key']
        submissions.append((command, key))
        if command == current and key not in commands:
            commands[key] = (str(uuid4()), 'saved current')
            raise httpx.ReadError('The setup acknowledgement was lost.', request=request)
        command_id, _output = commands.setdefault(key, (str(uuid4()), 'saved previous'))
        receipt = {'id': command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY}
        if command == current:
            receipt.update(status=terminal, cancel_reason=reason if terminal == 'completed' else None)
        return httpx.Response(202, json=receipt)

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        output = next(output for known_id, output in commands.values() if known_id == command_id)
        if output == 'saved current' and terminal == 'isolate_failed':
            return result(SimpleNamespace(command_id=command_id), terminal, stdout=output, returncode=None, error=reason)
        return result(SimpleNamespace(command_id=command_id), stdout=output)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    if entrypoint == 'run-after-setup-delete-denied':
        api_stub.routes['DELETE', path] = lambda _request: httpx.Response(403)

    def invoke():
        if entrypoint == 'install':
            with configured.scope as isolate:
                isolate.install('previous', 'current', 'next')
        elif entrypoint == 'chain':
            with configured.scope as isolate:
                isolate.chain('previous', 'current', 'next', exception=True)
        elif entrypoint == 'chain-after-setup':
            configured.chain('current', 'next', exception=True, state=b'state', infrastructure_retries=1)
        elif entrypoint.startswith('run-after-setup'):
            configured.run('current', exception=True, state=b'state', infrastructure_retries=1)
        elif entrypoint == 'get':
            configured.get(b'state')
        else:
            configured.run('main', state=b'state', infrastructure_retries=1)

    expected = {
        'install': CannotInstallDependencyError if terminal == 'isolate_failed' else IsolateChainInterruptedError,
        'chain': NotSuccessfulRunError, 'chain-after-setup': NotSuccessfulRunError, 'packages': InterruptedInstallationError,
        'run-after-setup': NotSuccessfulRunError, 'run-after-setup-delete-denied': PermissionDeniedError,
        'prepare': PreparationCommandFailedError, 'packages-and-prepare': PreparationCommandFailedError,
    }
    with pytest.raises(expected.get(entrypoint, expected[stage])) as caught:
        invoke()
    interruption = caught.value if isinstance(caught.value, IsolateChainInterruptedError) else caught.value.__cause__
    assert isinstance(interruption, IsolateChainInterruptedError)
    assert [step.stdout for step in interruption.results] == ['saved previous', 'saved current']
    if isinstance(caught.value, PermissionDeniedError):
        assert caught.value.results == interruption.results
    assert interruption.results[-1].status == terminal
    if terminal == 'isolate_failed':
        assert interruption.results[-1].error == reason
    assert [name for name, _key in submissions] == [previous, current, current]
    assert submissions[1][1] == submissions[2][1]
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('next_phase', ['prepare', 'work'])
def test_linked_expiry_preserves_setup_results_across_phases(next_phase, configured, api_stub, tracked_leases):
    configured.packages = ['setup']
    configured.prepare = ['prepare'] if next_phase == 'prepare' else None
    path = f'/v1/isolates/{api_stub.isolate_id}'
    commands = []

    def submit(request):
        command = json.loads(request.content)['command']
        commands.append(command)
        if command == next_phase:
            tracked_leases[-1].fail(IsolateLeaseExpiredError('The isolate lease expired.'))
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, stdout='installed package')
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': 'isolate_expired',
    }])
    with pytest.raises(PreparationCommandFailedError if next_phase == 'prepare' else IsolateChainInterruptedError) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    interruption = caught.value.__cause__ if next_phase == 'prepare' else caught.value
    assert isinstance(interruption, IsolateChainInterruptedError)
    assert [output.stdout for output in interruption.results] == ['installed package']
    assert commands == [pip_install('setup'), next_phase]
    assert len(tracked_leases) == 1


@pytest.mark.parametrize('stage', ['prepare', 'packages'])
@pytest.mark.parametrize(('entrypoint', 'cleanup_status', 'renew_status'), [
    *[(entrypoint, cleanup_status, renew_status) for entrypoint, cleanup_status in (('get', 404), ('get', 503), ('get', 403), ('run', 404)) for renew_status in (409, 503)],
    ('run', 401, 401), ('run', 403, 403),
])
def test_renewal_failure_after_successful_setup_keeps_its_results(stage, entrypoint, cleanup_status, renew_status, configured, api_stub, tracked_leases):  # noqa: PLR0913
    setattr(configured, stage, ['setup'])
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    reads_result = threading.Event()

    def renew(_request):
        if reads_result.is_set():
            detail = {401: 'Invalid or expired token', 403: 'Token lacks required scope'}.get(renew_status, 'Isolate is no longer renewable')
            return httpx.Response(renew_status, json={'detail': detail})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(_request):
        reads_result.set()
        assert tracked_leases[0].stop.wait(2)
        return result(api_stub, stdout='successful setup')

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(cleanup_status)
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None,
    }])
    invoke = (lambda: configured.get(b'state')) if entrypoint == 'get' else (lambda: configured.run('work', state=b'state', infrastructure_retries=1))
    expected = {401: InvalidTokenError, 403: PermissionDeniedError}.get(renew_status, IsolateChainInterruptedError)
    with pytest.raises(expected) as caught:
        invoke()
    assert type(caught.value) is expected
    assert [result.stdout for result in caught.value.results] == ['successful setup']
    if isinstance(caught.value, APIError):
        assert caught.value.status_code == renew_status
    else:
        assert type(caught.value.__cause__) is IsolateLostError
    assert len(tracked_leases) == 1
    assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == 1
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('probe_status', [200, 403, 503])
def test_unconfirmed_renewal_failure_at_handoff_keeps_the_ordinary_error(probe_status, configured, api_stub, tracked_leases):
    configured.prepare = ['setup']
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    preparing = threading.Event()

    def renew(_request):
        if preparing.is_set():
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(_request):
        preparing.set()
        assert tracked_leases[0].stop.wait(2)
        return result(api_stub, stdout='successful setup')

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(probe_status, json=isolate_payload(api_stub))
    api_stub.routes['POST', '/v1/commands/results'] = poll
    with pytest.raises(ServerUnavailableError) as caught:
        configured.get(b'state')
    assert caught.value.status_code == 503
    assert tracked_leases[0].loss is None
    assert any((r.method, r.url.path) == ('DELETE', path) for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('stage', ['packages', 'prepare'])
@pytest.mark.parametrize('expected', [ServerUnavailableError, ProtocolError, _LeaseStateUnconfirmedError])
def test_setup_handoff_preserves_the_last_result_when_cleanup_confirms_loss(stage, expected, configured, api_stub, tracked_leases):
    setattr(configured, stage, ['setup'])
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling = threading.Event()
    deleting = threading.Event()
    probes = []

    def renew(_request):
        if not polling.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub))
        if expected is ProtocolError:
            return httpx.Response(200, content=b'invalid lease receipt')
        if expected is _LeaseStateUnconfirmedError:
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))
        return httpx.Response(503)

    def poll(_request):
        polling.set()
        assert tracked_leases[0].stop.wait(2)
        return result(api_stub, stdout='finished setup')

    def delete(_request):
        deleting.set()
        return httpx.Response(504)

    def inspect(_request):
        probes.append(deleting.is_set())
        if probes[-1]:
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        if expected is _LeaseStateUnconfirmedError:
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
        return httpx.Response(503)

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': None,
    }])
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    with pytest.raises(expected) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert [step.stdout for step in caught.value.results] == ['finished setup']
    if isinstance(caught.value, APIError):
        assert caught.value.status_code == 503
    assert probes == [False, True]
    assert isinstance(tracked_leases[0].loss, IsolateLostError)
    assert [json.loads(r.content)['command'] for r in api_stub.requests if r.url.path.endswith('/commands')] == [
        pip_install('setup') if stage == 'packages' else 'setup',
    ]


def test_prepare_failure_keeps_the_packages_and_prepare_prefix_when_cleanup_confirms_loss(configured, api_stub):
    configured.packages = ['example']
    configured.prepare = ['first', 'second']
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    clearing = threading.Event()
    commands = {}

    def submit(request):
        command_id = str(uuid4())
        commands[command_id] = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        if commands[command_id] == 'second':
            return httpx.Response(503)
        return result(SimpleNamespace(command_id=command_id), stdout=commands[command_id])

    def delete(_request):
        clearing.set()
        return httpx.Response(504)

    def inspect(_request):
        if clearing.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        return httpx.Response(503)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    with pytest.raises(PreparationCommandFailedError) as caught:
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert isinstance(caught.value.__cause__, ServerUnavailableError)
    assert [step.stdout for step in caught.value.__cause__.results] == [pip_install('example'), 'first']
    assert list(commands.values()) == [pip_install('example'), 'first', 'second']
    assert all(client.is_closed for client in api_stub.clients)


def test_loss_before_handoff_without_setup_keeps_the_infrastructure_error(configured, api_stub, monkeypatch):
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    allocated = threading.Event()
    get = configured._get

    def before_handoff(*args, **kwargs):
        isolate = get(*args, **kwargs)
        allocated.set()
        assert isolate._lease.stop.wait(2)
        return isolate

    def renew(_request):
        if allocated.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    monkeypatch.setattr(configured, '_get', before_handoff)
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(404)
    with pytest.raises(IsolateLostError):
        configured.get(b'state')
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('rejected_package', ['first', 'next'])
@pytest.mark.parametrize('proof', ['host-loss', 'ttl'])
def test_direct_installation_keeps_the_completed_prefix_on_generic_loss(rejected_package, proof, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submissions = []

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if command == pip_install(rejected_package):
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    api_stub.routes['POST', f'{path}/commands'] = submit
    if proof == 'ttl':
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        api_stub.routes['GET', path] = lambda _request: httpx.Response(
            200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY),
        )
        expected = IsolateLeaseExpiredError
    else:
        api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        expected = IsolateLostError if rejected_package == 'first' else IsolateChainInterruptedError

    with configured.scope as isolate, pytest.raises(expected) as caught:
        isolate.install('first', 'next')
    assert type(caught.value) is expected
    if expected is IsolateChainInterruptedError:
        assert [output.stdout for output in caught.value.results] == ['ok\n']
        assert type(caught.value.__cause__) is IsolateLostError
    expected_packages = ['first', 'next'] if rejected_package == 'next' else ['first']
    assert submissions == [pip_install(package) for package in expected_packages]


@pytest.mark.parametrize(('stage', 'expected', 'policy'), [
    ('packages', InterruptedInstallationError, False),
    ('prepare', PreparationCommandFailedError, False),
    ('work', IsolateUnavailableError, False),
    ('work', IsolateUnavailableError, IsolateLostError),
])
def test_host_loss_does_not_replay_commands_already_accepted_during_setup(stage, expected, policy, configured, api_stub):
    configured.packages = ['first', 'next'] if stage == 'packages' else ['first']
    configured.prepare = ['prepare'] if stage == 'prepare' else None
    if stage == 'work':
        configured.packages = None
        configured.prepare = ['first']

    rejected = {'packages': pip_install('next'), 'prepare': 'prepare', 'work': 'work'}[stage]
    completed = 'first' if stage == 'work' else pip_install('first')
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    first_path = f'/v1/isolates/{first_id}'
    allocations = iter((first_id, next_id))
    submissions = []

    def allocate(_request):
        api_stub.isolate_id = next(allocations)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        command = json.loads(request.content)['command']
        submissions.append(command)
        if api_stub.isolate_id == first_id and command == rejected:
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{first_path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{next_id}/commands'] = submit
    api_stub.routes['GET', first_path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='sleep'))
    with pytest.raises(expected) as caught:
        configured.run('work', exception=policy, state=b'state', infrastructure_retries=1)
    failure = caught.value if stage == 'work' else caught.value.__cause__
    assert isinstance(failure, IsolateUnavailableError)
    assert not isinstance(failure, InfrastructureError)
    assert submissions == [completed, rejected]


@pytest.mark.parametrize(('renew_status', 'isolate_status', 'replaced'), [
    (409, 'failed', True),
    (503, 'failed', True),
    (503, 'expired', True),
    (409, 'failed-after-probe-error', True),
    (409, 'expired-after-probe-error', True),
    (200, 'failed', True),
    (200, 'ready', False),
    (503, 'ready', False),
    (503, 'denied', False),
])
def test_reuse_pool_replaces_an_unusable_isolate_for_the_next_task(renew_status, isolate_status, replaced, configured, api_stub, tracked_leases):  # noqa: PLR0913, PLR0915
    configured.prepare = ['setup']
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    first_id, next_id = api_stub.isolate_id, str(uuid4())
    first_path = f'/v1/isolates/{first_id}'
    allocations = iter((first_id, next_id))
    accepted = {}
    first_poll = threading.Event()
    probes = []
    delayed_confirmation = isolate_status.endswith('-after-probe-error')
    expired = isolate_status.startswith('expired')

    def allocate(_request):
        api_stub.isolate_id = next(allocations)
        if expired and api_stub.isolate_id == first_id:
            return httpx.Response(202, headers={'Date': 'Tue, 08 Dec 2026 12:00:00 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        command_id = str(uuid4())
        accepted[command_id] = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def renew(_request):
        if first_poll.is_set():
            if expired and probes:
                return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
            if renew_status == 503:
                return httpx.Response(503)
            if renew_status == 200:
                return httpx.Response(200, headers={'Date': 'bad-date'}, json=isolate_payload(api_stub))
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        if expired:
            return httpx.Response(200, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(200, json=isolate_payload(api_stub))

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        if accepted[command_id] == 'first':
            first_poll.set()
            assert tracked_leases[0].stop.wait(2)
            if renew_status == 409 and not delayed_confirmation:
                return httpx.Response(503)
        return result(SimpleNamespace(command_id=command_id))

    def inspect(_request):
        probes.append(True)
        if delayed_confirmation and len(probes) == 1:
            return httpx.Response(503)
        if isolate_status == 'denied':
            return httpx.Response(403)
        if expired:
            headers = {} if delayed_confirmation else {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
            return httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
        return httpx.Response(200, json=isolate_payload(api_stub, 'failed' if delayed_confirmation else isolate_status, error='run_timeout'))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{first_path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{next_id}/commands'] = submit
    api_stub.routes['POST', f'{first_path}/renew'] = renew
    api_stub.routes['GET', first_path] = inspect
    api_stub.routes['DELETE', first_path] = lambda _request: httpx.Response(404 if replaced else 202)
    api_stub.routes['POST', '/v1/commands/results'] = poll
    pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
    try:
        first = pool.run('first')
        second = pool.run('next task')
    finally:
        pool.kill()

    first_failed = renew_status == 409 and not delayed_confirmation
    assert type(first.exception) is (IsolateChainInterruptedError if first_failed else type(None))
    assert [output.success for output in first.results] == ([] if first_failed else [True])
    if replaced:
        assert second.exception is None
        assert second.results[0].success
        assert list(accepted.values()) == ['setup', 'first', 'setup', 'next task']
    else:
        assert type(second.exception) is (ProtocolError if renew_status == 200 else ServerUnavailableError)
        assert list(accepted.values()) == ['setup', 'first']
    assert len(tracked_leases) == (2 if replaced else 1)
    assert len(probes) == (3 if not replaced else 2 if delayed_confirmation or expired else 1)


@pytest.mark.parametrize('reuse', [True, False])
@pytest.mark.parametrize(('status_after_quota', 'initial_request'), [
    ('ready', 'direct'), ('destroyed', 'direct'), ('expired', 'direct'),
    ('ready', 'not-sent'), ('ready', 'uncertain'), ('ready', 'different-conflict'),
])
def test_rejected_quota_does_not_permanently_poison_future_pool_tasks(
    reuse, status_after_quota, initial_request, configured, api_stub,
):
    first_attempt_failed = initial_request in ('uncertain', 'not-sent')
    configured.settings.retry_attempts = 2 if first_attempt_failed else 1
    old, replacement = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{old}'
    allocations = []
    submissions = []
    retry_id = str(uuid4())
    expired_at = '2026-12-08T12:00:30.500Z'
    later = {'Date': 'Tue, 08 Dec 2026 12:00:31 GMT'}

    def allocate(_request):
        api_stub.isolate_id = replacement if allocations else old
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, expires_at=expired_at if api_stub.isolate_id == old and status_after_quota == 'expired' else LIVE_EXPIRY,
        ))

    def submit(request):
        submissions.append(api_stub.isolate_id)
        if first_attempt_failed and len(submissions) == 1:
            failure = httpx.ReadTimeout if initial_request == 'uncertain' else httpx.ConnectTimeout
            raise failure('The first attempt did not return a response.', request=request)
        if len(submissions) == configured.settings.retry_attempts:
            detail = 'Pending command quota exceeded' if initial_request != 'different-conflict' else 'Idempotency key was used with a different request'
            return httpx.Response(409, json={'detail': detail})
        if api_stub.isolate_id == old and status_after_quota in ('destroyed', 'expired'):
            return httpx.Response(409, headers=later, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={
            'id': retry_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued',
            'queued_deadline': '2099-01-01T00:00:00Z',
        })

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['POST', f'/v1/isolates/{replacement}/commands'] = submit
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers=later, json=isolate_payload(
            api_stub, 'ready' if status_after_quota == 'expired' else status_after_quota,
            expires_at=expired_at if status_after_quota == 'expired' else LIVE_EXPIRY,
        ),
    )
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(
        SimpleNamespace(command_id=retry_id), stdout='second task',
    )

    pool = configured.pool(size=1, reuse=reuse, state=b'state', infrastructure_retries=1)
    try:
        first = pool.run('quota exceeded')
        second = pool.run('quota has cleared')
    finally:
        pool.kill()
    assert type(first.exception) is APIError
    assert first.exception.status_code == 409
    assert not first.results
    if reuse and initial_request in ('uncertain', 'different-conflict'):
        assert type(second.exception) is APIError
        assert second.exception is not first.exception
        assert second.exception.args == first.exception.args
        assert second.exception.status_code == first.exception.status_code
        assert second.exception.idempotency_key == first.exception.idempotency_key
        assert not second.results
        assert submissions == [old] * configured.settings.retry_attempts
    else:
        assert second.exception is None
        assert second.results[0].stdout == 'second task'
    expected = [old] if reuse and status_after_quota == 'ready' else [old, replacement]
    assert allocations == expected


def test_overlapping_state_conflicts_keep_the_selected_failure_verifiable(configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    ids = iter((first_id, replacement_id))
    foreground_probing = threading.Event()
    probes = []

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def inspect(request):
        probes.append(request)
        if threading.current_thread() is tracked_leases[0].thread:
            return httpx.Response(503)
        if not foreground_probing.is_set():
            foreground_probing.set()
            assert tracked_leases[0].stop.wait(2)
            return httpx.Response(503)
        return httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))

    def renew(_request):
        if foreground_probing.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
    api_stub.routes['GET', path] = inspect
    api_stub.routes['POST', f'{path}/renew'] = renew
    pool = configured.pool(size=1, reuse=True, state=b'state', infrastructure_retries=1)
    try:
        first = pool.run('first task')
        second = pool.run('next task')
    finally:
        pool.kill()

    assert type(first.exception) is APIError
    assert first.exception.status_code == 409
    assert second.exception is None
    assert second.results[0].success
    assert len(probes) == 3
    assert len(tracked_leases) == 2


@pytest.mark.parametrize('action', ['commands', 'snapshots'])
@pytest.mark.parametrize('explicit_id', ['wrong-isolate', 'null'])
def test_an_acknowledgement_for_a_different_isolate_is_not_polled_or_cancelled(action, explicit_id, configured, api_stub):
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['POST', f'{path}/{action}'] = lambda _request: httpx.Response(202, json={
        'id': api_stub.command_id if action == 'commands' else api_stub.operation_id,
        'isolate_id': str(uuid4()) if explicit_id == 'wrong-isolate' else None,
        'queued_deadline': LIVE_EXPIRY,
    })
    with configured.scope as isolate:
        operation = (lambda: isolate.run('work')) if action == 'commands' else isolate.read
        with pytest.raises(ProtocolError):
            operation()
        assert isolate._lease.loss is None
    assert not any('/commands/' in r.url.path or r.url.path.startswith('/v1/operations/') for r in api_stub.requests)


def test_a_delayed_successful_renewal_keeps_a_fresh_lease_live(configured, api_stub, monkeypatch):
    local_time = [100.0]
    clock = SimpleNamespace(perf_counter=lambda: local_time[0])
    monkeypatch.setattr(api_module, 'time', clock)
    monkeypatch.setattr(isolate_module, 'time', clock)
    configured.settings.request_timeout = 20

    def renew(_request):
        local_time[0] += 9.5
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:30.250Z'))

    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = renew
    with closing(API(configured.settings, 'valid-token')) as api:
        reply = api.request_on_isolate(api_stub.isolate_id, 'renew')
        lease = _Lease(api, api_stub.isolate_id, reply, reply.mapping())
        assert lease.renew_at <= local_time[0]
        assert lease.deadline >= local_time[0] + 9.25


def test_successful_renewal_supersedes_its_lagging_date_receipt(configured, api_stub):
    expiry = when('2026-12-08T12:00:20.800Z')
    headers = {'Date': format_datetime(expiry + timedelta(seconds=1), usegmt=True)}
    path = f'/v1/isolates/{api_stub.isolate_id}/renew'
    api_stub.routes['POST', path] = lambda _request: httpx.Response(
        200, headers=headers, json=isolate_payload(api_stub, expires_at=expiry.isoformat()),
    )
    with closing(API(configured.settings, 'valid-token')) as api:
        observation = api.verify_expiry(api_stub.isolate_id, expiry)
    assert observation.expiry is None
    assert observation.renewed is True


@pytest.mark.parametrize('have_server_date', [False, True])
def test_local_clock_skew_cannot_expire_a_successful_renewal_without_date(have_server_date, configured, api_stub, monkeypatch):
    class SkewedDate(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.fromisoformat('2026-12-08T12:05:00+00:00').astimezone(tz)

    monkeypatch.setattr(api_module, 'datetime', SkewedDate)
    path = f'/v1/isolates/{api_stub.isolate_id}/renew'
    headers = {'Date': SERVER_DATE} if have_server_date else {}
    api_stub.routes['POST', path] = lambda _request: httpx.Response(200, headers=headers, json=isolate_payload(api_stub))
    with closing(API(configured.settings, 'valid-token')) as api:
        initial = api.request_on_isolate(api_stub.isolate_id, 'renew')
        lease = _Lease(api, api_stub.isolate_id, initial, initial.mapping())
        api_stub.routes['POST', path] = lambda _request: httpx.Response(
            200, json=isolate_payload(api_stub, expires_at='2026-12-08T12:02:20Z'),
        )
        renewed = api.request_on_isolate(api_stub.isolate_id, 'renew')
        lease._schedule_renewal(renewed, renewed.mapping())
        if have_server_date:
            assert lease.deadline == initial.received_at + 120
        else:
            assert lease.deadline is None
        lease.check()


@pytest.mark.parametrize('detail', ['Agent is not accepting work', 'Isolate is not ready'])
@pytest.mark.parametrize('timing', ['before-verification', 'after-verification'])
def test_a_stale_status_probe_cannot_expire_a_newer_confirmed_renewal(detail, timing, configured, api_stub, monkeypatch):
    configured.settings.renew_interval = 0.02
    path = f'/v1/isolates/{api_stub.isolate_id}'
    probe_started = threading.Event()
    new_lease_received = threading.Event()
    original_schedule = _Lease._schedule_renewal
    original_verify = _Lease._verify_observed_expiry
    stale_expiry = '2026-12-08T12:00:21.250Z'

    def schedule(lease, reply, payload):
        original_schedule(lease, reply, payload)
        if reply.headers.get('date') == 'Tue, 08 Dec 2026 12:00:22 GMT':
            new_lease_received.set()

    def renew(_request):
        if probe_started.is_set():
            return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(api_stub))
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=stale_expiry))

    def probe(_request):
        payload = isolate_payload(api_stub, expires_at=stale_expiry)
        if timing == 'before-verification':
            probe_started.set()
            assert new_lease_received.wait(2)
        return httpx.Response(200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=payload)

    def verify(lease, observed, expiry, **kwargs):
        observation = original_verify(lease, observed, expiry, **kwargs)
        if timing == 'after-verification':
            probe_started.set()
            assert new_lease_received.wait(2)
        return observation

    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    monkeypatch.setattr(_Lease, '_verify_observed_expiry', verify)
    api_stub.routes['POST', '/v1/isolates'] = renew
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(409, json={'detail': detail})
    api_stub.routes['GET', path] = probe
    with configured.scope as isolate:
        with pytest.raises(APIError) as caught:
            isolate.read()
        assert caught.value.status_code == 409
        assert isolate.run('work').success


@pytest.mark.parametrize('renewal', ['confirmed', 'ack-lost', 'forbidden-after-retry', 'still-expired', 'probe-failed'])
def test_expiry_probe_waits_for_an_already_inflight_renewal(renewal, configured, api_stub):  # noqa: PLR0915
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 2 if renewal == 'forbidden-after-retry' else 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    probe_started = threading.Event()
    renewed_on_server = threading.Event()
    probe_returning = threading.Event()
    release_ack = threading.Event()
    probes = []
    renewal_attempts = []

    def renew(request):
        if probe_started.is_set():
            renewal_attempts.append(request)
            renewed_on_server.set()
            assert release_ack.wait(2)
            if renewal == 'forbidden-after-retry' and len(renewal_attempts) > 1:
                return httpx.Response(403)
            if renewal == 'still-expired' and len(renewal_attempts) > 1:
                return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
            if renewal != 'confirmed':
                raise httpx.ReadError('The renewal acknowledgement was lost.', request=request)
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
        return httpx.Response(200, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))

    def inspect(request):
        probes.append(request)
        headers = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
        if len(probes) > 1:
            if renewal == 'probe-failed':
                return httpx.Response(503)
            expiry = SUBSECOND_EXPIRY if renewal == 'still-expired' else LIVE_EXPIRY
            return httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))
        stale = isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY)
        probe_started.set()
        assert renewed_on_server.wait(2)
        probe_returning.set()
        return httpx.Response(200, headers=headers, json=stale)

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers={'Date': 'Tue, 08 Dec 2026 12:00:00 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY),
    )
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/snapshots'] = lambda _request: httpx.Response(409, json={'detail': 'Agent is not accepting work'})
    api_stub.routes['GET', path] = inspect
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as pool:
        snapshot = pool.submit(isolate.read)
        try:
            assert probe_returning.wait(2)
            with pytest.raises(FutureTimeoutError):
                snapshot.result(timeout=0.1)
        finally:
            release_ack.set()
        expected = IsolateLeaseExpiredError if renewal == 'still-expired' else APIError
        with pytest.raises(expected) as caught:
            snapshot.result(timeout=2)
        assert type(caught.value) is expected
        if expected is APIError:
            assert caught.value.status_code == 409
            assert isolate._lease.loss is None
        if renewal == 'confirmed':
            assert isolate.run('work').success
    assert len(probes) == (1 if renewal == 'confirmed' else 3)


@pytest.mark.parametrize('renewal', ['committed', 'expired', 'unavailable'])
def test_timed_out_renewal_needs_a_server_confirmed_expiry(renewal, configured, api_stub):
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    attempts = []
    deleted = threading.Event()
    renewal_allowed = threading.Event()

    def renew(request):
        assert renewal_allowed.wait(2)
        attempts.append(request)
        if len(attempts) == 1:
            raise httpx.ReadTimeout('The request timed out before the server finished the transaction.', request=request)
        if renewal == 'expired':
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        if renewal == 'unavailable':
            return httpx.Response(503)
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def delete(_request):
        deleted.set()
        return httpx.Response(202)

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers={'Date': 'Tue, 08 Dec 2026 12:00:00 GMT'}, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY),
    )
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'},
        json=isolate_payload(api_stub, 'destroying' if deleted.is_set() else 'ready', expires_at=SUBSECOND_EXPIRY),
    )
    with configured.scope as isolate:
        renewal_allowed.set()
        assert isolate._lease.stop.wait(2)
        expected = IsolateLeaseExpiredError if renewal == 'expired' else ServerUnavailableError
        with pytest.raises(expected) as caught:
            isolate.run('work')
        assert type(caught.value) is expected
        if renewal != 'expired':
            assert isolate._lease.loss is None
    assert len(attempts) == 2
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)


@pytest.mark.parametrize('confirmation', ['expired', 'live', 'unavailable', 'version-changed'])
def test_retried_renewal_rejection_can_confirm_expiry_of_a_newer_lease(confirmation, configured, api_stub):
    configured.settings.renew_interval = 0.02
    configured.settings.retry_attempts = 2
    path = f'/v1/isolates/{api_stub.isolate_id}'
    new_expiry = '2026-12-08T12:00:40.800Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:00:40 GMT'}
    attempts = []
    probes = []
    renewal_allowed = threading.Event()

    def renew(request):
        assert renewal_allowed.wait(2)
        attempts.append(request)
        if len(attempts) == 1:
            raise httpx.ReadTimeout('The server renewed but the acknowledgement was lost.', request=request)
        if len(attempts) == 2 or confirmation in ('expired', 'version-changed'):
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is no longer renewable'})
        if confirmation == 'unavailable':
            return httpx.Response(503)
        return httpx.Response(200, headers=headers, json=isolate_payload(api_stub))

    def inspect(request):
        probes.append(request)
        expiry = '2026-12-08T12:00:40.950Z' if confirmation == 'version-changed' and len(probes) > 1 else new_expiry
        return httpx.Response(200, headers=headers, json=isolate_payload(api_stub, expires_at=expiry))

    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:30Z'),
    )
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    with configured.scope as isolate:
        renewal_allowed.set()
        assert isolate._lease.stop.wait(2)
        if confirmation == 'expired':
            with pytest.raises(IsolateLeaseExpiredError):
                isolate.run('work')
        else:
            assert type(isolate._lease.failure) is APIError
            assert isolate._lease.loss is None
    assert len(attempts) == 3
    assert len(probes) == {'expired': 3, 'live': 1, 'unavailable': 2, 'version-changed': 2}[confirmation]


@pytest.mark.parametrize('action', ['commands', 'snapshots'])
@pytest.mark.parametrize('confirmed', [False, True])
def test_preaccept_rejection_verifies_new_version_after_a_lost_renewal_ack(action, confirmed, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    first_id, replacement_id = api_stub.isolate_id, str(uuid4())
    path = f'/v1/isolates/{first_id}'
    ids = iter((first_id, replacement_id))
    new_expiry = '2026-12-08T12:00:40.800Z'
    headers = {'Date': 'Tue, 08 Dec 2026 12:00:40 GMT'}
    submitted = threading.Event()
    deleted = threading.Event()
    renewals = []

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        expiry = '2026-12-08T12:00:30Z' if api_stub.isolate_id == first_id else LIVE_EXPIRY
        return httpx.Response(202, json=isolate_payload(api_stub, expires_at=expiry))

    def submit(_request):
        submitted.set()
        assert tracked_leases[0].stop.wait(2)
        return httpx.Response(409, headers=headers, json={'detail': 'Isolate is not ready'})

    def renew(request):
        if not submitted.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:30Z'))
        renewals.append(request)
        if len(renewals) == 1:
            raise httpx.ReadTimeout('The committed renewal was not acknowledged.', request=request)
        if confirmed:
            return httpx.Response(409, headers=headers, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(503)

    def delete(_request):
        deleted.set()
        return httpx.Response(202)

    api_stub.routes['POST', '/v1/isolates'] = allocate
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['POST', f'{path}/{action}'] = submit
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['GET', path] = lambda _request: httpx.Response(
        200, headers=headers, json=isolate_payload(api_stub, 'destroying' if deleted.is_set() else 'ready', expires_at=new_expiry),
    )
    if action == 'commands' and confirmed:
        assert configured.run('work', state=b'state', infrastructure_retries=1).success
        assert [r.url.path for r in api_stub.requests if r.url.path.endswith('/commands')] == [
            f'{path}/commands', f'/v1/isolates/{replacement_id}/commands',
        ]
    else:
        with configured.scope as isolate:
            fetch = isolate.read if action == 'snapshots' else (lambda: isolate.run('work'))
            expected = IsolateLeaseExpiredError if confirmed else APIError
            with pytest.raises(expected) as caught:
                fetch()
            assert type(caught.value) is expected
        assert len(tracked_leases) == 1
    assert len(renewals) == 2


def test_addressed_obsolete_snapshot_proves_loss_even_when_isolate_state_is_unavailable(configured, api_stub):
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = lambda _request: httpx.Response(200, json={
        'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'obsolete', 'error': None,
    })
    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes['GET', path] = lambda _request: httpx.Response(503)
    with configured.scope as isolate, pytest.raises(IsolateLostError):
        isolate.read()
    assert not any(r.method == 'GET' and r.url.path == path for r in api_stub.requests)


@pytest.mark.parametrize('poll_status', [404, 503])
@pytest.mark.parametrize('host_lost', [False, True])
def test_snapshot_poll_failure_between_renewals_checks_original_isolate_and_operation(poll_status, host_lost, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    isolate_path = f'/v1/isolates/{api_stub.isolate_id}'
    operation_path = f'/v1/operations/{api_stub.operation_id}'
    polls = []

    def poll(request):
        polls.append(request.url.path)
        if len(polls) == 1:
            return httpx.Response(poll_status)
        return httpx.Response(200, json={
            'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot',
            'status': 'completed', 'artifact_id': api_stub.artifact_id,
        })

    api_stub.routes['GET', isolate_path] = lambda _request: httpx.Response(200, json=isolate_payload(
        api_stub, 'failed' if host_lost else 'ready', error='agent_lease_expired' if host_lost else None,
    ))
    api_stub.routes['GET', operation_path] = poll
    with configured.scope as isolate:
        if host_lost:
            assert isolate.read() == api_stub.content
            assert isinstance(isolate._lease.loss, IsolateLostError)
        else:
            with pytest.raises(APIError) as caught:
                isolate.read()
            assert caught.value.status_code == poll_status
            assert isolate._lease.loss is None
    assert polls == [operation_path] * (2 if host_lost else 1)
    assert sum((r.method, r.url.path) == ('GET', isolate_path) for r in api_stub.requests) == 1


@pytest.mark.parametrize('outcome', ['saved', 'unavailable', 'obsolete'])
def test_snapshot_checks_lease_and_original_operation_after_a_stale_deadline(outcome, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    isolate_path = f'/v1/isolates/{api_stub.isolate_id}'
    operation_path = f'/v1/operations/{api_stub.operation_id}'
    polls = []
    checked = threading.Event()
    original_schedule = _Lease._schedule_renewal
    source = {'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot'}
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def schedule(lease, reply, payload):
        original_schedule(lease, reply, payload)
        lease.renew_at = lease.deadline + 1

    def inspect(_request):
        checked.set()
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at='2026-12-08T12:01:00Z'))

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(
        202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at='2026-12-08T12:00:20.250Z'),
    )
    api_stub.routes['GET', isolate_path] = inspect
    with configured.scope as isolate:
        def poll(request):
            polls.append(request.url.path)
            if len(polls) == 1:
                timer_paused.clear()
                assert isolate._lease.stop.wait(2)
                return httpx.Response(200, json={**source, 'status': 'accepted'})
            if outcome == 'obsolete':
                return httpx.Response(200, json={**source, 'status': 'obsolete'})
            if outcome == 'saved' and checked.is_set():
                return httpx.Response(200, json={**source, 'status': 'completed', 'artifact_id': api_stub.artifact_id})
            return httpx.Response(503)

        api_stub.routes['GET', operation_path] = poll
        if outcome == 'saved':
            assert isolate.read() == api_stub.content
        else:
            with pytest.raises(IsolateUnavailableError) as caught:
                isolate.read()
            assert not isinstance(caught.value, InfrastructureError)
        assert isolate._lease.loss is None
    assert checked.is_set()
    assert polls == [operation_path] * (2 if outcome == 'obsolete' else 3)
    assert sum(r.url.path.endswith('/snapshots') for r in api_stub.requests) == 1


@pytest.mark.parametrize(('outcome', 'expected'), [
    ('saved-after-delete', None), ('still-live', _LeaseStateUnconfirmedError), ('host-lost', IsolateLostError),
    ('own-obsolete-after-delete', IsolateLeaseExpiredError), ('early-obsolete', IsolateLostError),
    ('late-obsolete', IsolateLeaseExpiredError), ('malformed-finished-at', IsolateLeaseExpiredError),
])
def test_snapshot_reconciles_expiry_by_original_operation_id_during_retirement(outcome, expected, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    expiry = '2026-12-08T12:00:20.350Z'
    isolate_path = f'/v1/isolates/{api_stub.isolate_id}'
    operation_path = f'/v1/operations/{api_stub.operation_id}'
    statuses = {'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot'}
    retiring = threading.Event()
    polls = []
    original_schedule = _Lease._schedule_renewal
    perf_counter = isolate_module.time.perf_counter
    timer_paused = threading.Event()
    timer_paused.set()

    def paced_perf_counter():
        return perf_counter() - (10 if timer_paused.is_set() else 0)

    def schedule(lease, reply, payload):
        original_schedule(lease, reply, payload)
        lease.renew_at = lease.deadline + 1

    def delete(_request):
        retiring.set()
        return httpx.Response(202, headers={'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'}, json=isolate_payload(
            api_stub, 'destroying', expires_at=LIVE_EXPIRY if outcome == 'still-live' else expiry,
            error='agent_lease_expired' if outcome == 'host-lost' else None,
        ))

    monkeypatch.setattr(isolate_module, 'time', SimpleNamespace(perf_counter=paced_perf_counter, sleep=sleep))
    monkeypatch.setattr(_Lease, '_schedule_renewal', schedule)
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))
    api_stub.routes['GET', isolate_path] = lambda _request: httpx.Response(503)
    api_stub.routes['DELETE', isolate_path] = delete
    with configured.scope(state=b'state') as isolate:
        def poll(request):
            timer_paused.clear()
            assert isolate._lease.stop.wait(2)
            polls.append((request.url.path, retiring.is_set()))
            finished_at = {
                'early-obsolete': '2026-12-08T12:00:20.150Z', 'late-obsolete': '2026-12-08T12:00:20.500Z', 'malformed-finished-at': 'invalid',
            }.get(outcome)
            if finished_at is not None:
                return httpx.Response(200, json={**statuses, 'status': 'obsolete', 'finished_at': finished_at})
            if retiring.is_set() and outcome == 'saved-after-delete':
                return httpx.Response(200, json={**statuses, 'status': 'completed', 'artifact_id': api_stub.artifact_id})
            if retiring.is_set() and outcome == 'own-obsolete-after-delete':
                return httpx.Response(200, json={**statuses, 'status': 'obsolete'})
            return httpx.Response(503)

        api_stub.routes['GET', operation_path] = poll
        if expected is None:
            assert isolate.read() == api_stub.content
        else:
            with pytest.raises(expected) as caught:
                isolate.read()
            assert type(caught.value) is expected
    assert polls[0] == (operation_path, False)
    if outcome not in ('early-obsolete', 'late-obsolete', 'malformed-finished-at'):
        assert polls[-1] == (operation_path, True)
    assert sum(r.url.path.endswith('/snapshots') for r in api_stub.requests) == 1
    assert sum(r.method == 'DELETE' and r.url.path == isolate_path for r in api_stub.requests) == 1


@pytest.mark.parametrize('outcome', ['timeout', 'timeout-after-wait', 'lost', 'completed'])
def test_snapshot_rechecks_original_id_when_loss_and_the_local_deadline_race(outcome, configured, api_stub, monkeypatch):
    configured.settings.renew_interval = 0.02
    configured.settings.operation_timeout = 1
    host_lost = outcome in ('lost', 'completed')
    isolate_path = f'/v1/isolates/{api_stub.isolate_id}'
    operation_path = f'/v1/operations/{api_stub.operation_id}'
    polling = threading.Event()
    polls = []
    snapshot = {'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'accepted'}
    offset = 0.0
    clock = SimpleNamespace(perf_counter=lambda: perf_counter() + offset, sleep=sleep)
    monkeypatch.setattr(api_module, 'time', clock)
    monkeypatch.setattr(isolate_module, 'time', clock)

    def advance_deadline(_timeout=None):
        nonlocal offset
        offset = 2.0

    def renew(_request):
        if host_lost and polling.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    with configured.scope as isolate:
        if outcome == 'timeout-after-wait':
            monkeypatch.setattr(isolate._lease.stop, 'wait', advance_deadline)

        def poll(request):
            polls.append(request.url.path)
            if len(polls) == 1:
                polling.set()
                if host_lost:
                    assert isolate._lease.stop.wait(2)
                if outcome != 'timeout-after-wait':
                    advance_deadline()
            elif outcome == 'completed':
                return httpx.Response(200, json={**snapshot, 'status': 'completed', 'artifact_id': api_stub.artifact_id})
            return httpx.Response(200, json=snapshot)

        api_stub.routes['POST', f'{isolate_path}/renew'] = renew
        api_stub.routes['GET', isolate_path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        api_stub.routes['GET', operation_path] = poll
        if outcome == 'completed':
            assert isolate.read() == api_stub.content
        else:
            with pytest.raises(IsolateLostError if host_lost else OperationTimeoutError):
                isolate.read()
    assert polls == [operation_path] * (2 if host_lost else 1)


@pytest.mark.parametrize('status', ['queued', 'dispatched', 'running'])
def test_expired_renewal_is_recorded_before_pending_cancellation(status, configured, api_stub):
    configured.settings.renew_interval = 0.01
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling = threading.Event()
    token = SimpleToken()
    worker_cancellations = []

    def renew(_request):
        if polling.is_set():
            if threading.current_thread() is not isolate._lease.thread:
                return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
            token.cancel()
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))
        return httpx.Response(200, json=isolate_payload(api_stub))

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))
    with configured.scope as isolate:
        def poll(_request):
            polling.set()
            assert isolate._lease.stop.wait(2)
            return httpx.Response(200, json=[{'id': api_stub.command_id, 'status': status, 'result': None}])

        def cancel(_request):
            if threading.current_thread() is isolate._lease.thread:
                worker_cancellations.append(True)
                return httpx.Response(503)
            return httpx.Response(202)

        api_stub.routes['POST', '/v1/commands/results'] = poll
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
        api_stub.routes['POST', '/v1/commands/cancel'] = cancel
        with pytest.raises(IsolateUnavailableError) as caught:
            isolate.run('work', token=token)
        assert type(caught.value) is IsolateUnavailableError
        assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert not worker_cancellations


def test_server_expiry_cancellation_is_not_reported_as_caused_by_the_token(configured, api_stub):
    token = SimpleToken()
    cancel_submitted = threading.Event()

    def cancel(_request):
        cancel_submitted.set()
        return httpx.Response(202)

    def poll(_request):
        token.cancel()
        assert cancel_submitted.wait(2)
        return result(api_stub, 'cancelled', returncode=None, error='isolate_expired')

    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'isolate_expired',
    }])
    with configured.scope as isolate:
        output = isolate.run('work', token=token)
        assert isinstance(isolate._lease.loss, IsolateLeaseExpiredError)
    assert output.status == 'cancelled'
    assert not output.killed_by_token


@pytest.mark.parametrize('source', ['cancel', 'statuses'])
@pytest.mark.parametrize(('status', 'reason', 'by_token'), [('timed_out', 'timeout', False), ('cancelled', 'user', True)])
def test_server_outcome_survives_late_token_cancellation(source, status, reason, by_token, configured, api_stub):  # noqa: PLR0913
    token = SimpleToken()
    cancel_submitted = threading.Event()
    terminal = {'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': status, 'cancel_reason': reason}
    status_queries = []

    def cancel(_request):
        cancel_submitted.set()
        return httpx.Response(202, json=[terminal]) if source == 'cancel' else httpx.Response(202)

    def poll(_request):
        token.cancel()
        assert cancel_submitted.wait(2)
        return result(api_stub, status, returncode=None)

    def statuses(request):
        status_queries.append(json.loads(request.content)['ids'])
        return httpx.Response(200, json=[terminal])

    api_stub.routes['POST', '/v1/commands/cancel'] = cancel
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = statuses
    with configured.scope as isolate:
        output = isolate.run('work', token=token)
    assert output.status == status
    assert output.killed_by_token is by_token
    assert status_queries == ([[api_stub.command_id]] if status == 'cancelled' else [])


def test_cleanup_waits_for_an_inflight_terminal_result_before_interpreting_404(configured, api_stub, monkeypatch):
    isolate = configured.get(b'state')
    worker_waiting = threading.Event()
    result_started = threading.Event()
    release_result = threading.Event()
    operations = isolate._operations
    cleanup_threads = []

    class ObservedLock:
        acquire = staticmethod(operations.acquire)
        release = staticmethod(operations.release)

        def __enter__(self):
            if threading.current_thread() in cleanup_threads:
                worker_waiting.set()
            return operations.__enter__()

        def __exit__(self, *args):
            return operations.__exit__(*args)

    monkeypatch.setattr(isolate, '_operations', ObservedLock())

    def poll(_request):
        result_started.set()
        assert release_result.wait(2)
        return result(api_stub, 'isolate_failed', returncode=None, error='agent_lease_expired')

    def close():
        cleanup_threads.append(threading.current_thread())
        isolate.kill()

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(404)
    with ThreadPoolExecutor(max_workers=2) as pool:
        execution = pool.submit(isolate.run, 'work')
        try:
            assert result_started.wait(2)
            cleanup = pool.submit(close)
            assert worker_waiting.wait(2)
        finally:
            release_result.set()
        assert execution.result(timeout=2).status == 'isolate_failed'
        cleanup.result(timeout=2)
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('action', 'evidence'), [
    ('commands', 'none'), ('commands', 'lease'), ('commands', 'receipt'), ('commands', 'abort'),
    ('commands', 'saved'), ('commands', 'pending'), ('commands', 'missing'), ('commands', 'pending-deletion'),
    ('snapshots', 'none'), ('snapshots', 'lease'), ('snapshots', 'receipt'), ('snapshots', 'saved'),
    ('snapshots', 'pending'), ('snapshots', 'missing'), ('snapshots', 'locally-obsolete'), ('snapshots', 'externally-obsolete'),
    ('snapshots', 'timed-out-obsolete'),
    ('snapshots', 'replayed-obsolete'),
])
def test_close_does_not_hide_the_outcome_of_an_inflight_accepted_operation(action, evidence, configured, api_stub):  # noqa: PLR0915
    configured.settings.renew_interval = 0.02
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    post_started = threading.Event()
    delete_started = threading.Event()
    snapshot = action == 'snapshots'
    operation_id = api_stub.operation_id if snapshot else api_stub.command_id
    route = ('GET', f'/v1/operations/{operation_id}') if snapshot else ('POST', '/v1/commands/results')
    submissions = []

    def submit(request):
        submissions.append(request.headers['Idempotency-Key'])
        post_started.set()
        assert delete_started.wait(2)
        if evidence == 'replayed-obsolete':
            if len(submissions) == 1:
                raise httpx.ReadError('The original snapshot receipt was lost.', request=request)
            return httpx.Response(202, json={
                'id': operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'obsolete', 'error': None,
            })
        receipt = {'id': operation_id, 'queued_deadline': LIVE_EXPIRY}
        if evidence == 'receipt':
            receipt.update(status='completed', isolate_id=api_stub.isolate_id, artifact_id=api_stub.artifact_id)
        if evidence in ('saved', 'pending', 'missing', 'locally-obsolete', 'externally-obsolete', 'timed-out-obsolete', 'pending-deletion'):
            receipt.update(status='pending' if snapshot else 'queued', isolate_id=api_stub.isolate_id)
            if snapshot:
                receipt['kind'] = 'snapshot'
        return httpx.Response(202, json=receipt)

    def renew(_request):
        if evidence == 'lease' and post_started.is_set():
            return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        return httpx.Response(200, json=isolate_payload(api_stub))

    def delete(_request):
        delete_started.set()
        if evidence == 'timed-out-obsolete':
            return httpx.Response(503)
        return httpx.Response(404 if evidence == 'lease' else 202)

    api_stub.routes['POST', f'{path}/{action}'] = submit
    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
    api_stub.routes['DELETE', path] = delete
    if evidence == 'abort':
        api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(202, json=[{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'isolate_deleted',
        }])
        api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, 'cancelled', returncode=None, stdout='closed by server')
    if evidence in ('pending', 'missing'):
        pending = {'id': operation_id, 'status': 'accepted'} if snapshot else [{'id': operation_id, 'status': 'running', 'result': None}]
        api_stub.routes[route] = lambda _request: httpx.Response(404) if evidence == 'missing' else httpx.Response(200, json=pending)
    if evidence == 'pending-deletion':
        pending = {'id': operation_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancel_requested'}
        api_stub.routes[route] = lambda _request: httpx.Response(200, json=[{**pending, 'result': None}])
        for path_name in ('statuses', 'cancel'):
            api_stub.routes['POST', f'/v1/commands/{path_name}'] = lambda _request: httpx.Response(200, json=[{
                **pending, 'cancel_reason': 'isolate_deleted',
            }])
    obsolete_reasons = {'externally-obsolete': 'agent_lease_expired', 'timed-out-obsolete': 'snapshot_timeout'}
    if evidence.endswith('obsolete'):
        api_stub.routes[route] = lambda _request: httpx.Response(200, json={
            'id': operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'obsolete',
            'error': obsolete_reasons.get(evidence),
        })
    if not snapshot and evidence in ('saved', 'pending', 'missing'):
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(503)
        api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(503)
    operation = isolate.read if snapshot else (lambda: isolate.run('work'))
    with ThreadPoolExecutor(max_workers=2) as pool:
        execution = pool.submit(operation)
        try:
            assert post_started.wait(2)
            if evidence == 'lease':
                assert isolate._lease.stop.wait(2)
            cleanup = pool.submit(isolate.kill)
            if evidence in ('lease', 'receipt', 'abort', 'saved'):
                output = execution.result(timeout=2)
                if action == 'commands':
                    assert output.stdout == ('closed by server' if evidence == 'abort' else 'ok\n')
                else:
                    assert output == api_stub.content
            else:
                with pytest.raises(IsolateLostError if evidence in obsolete_reasons else IsolateClosedError):
                    execution.result(timeout=2)
            cleanup.result(timeout=2)
        finally:
            delete_started.set()
    looks_up_result = evidence != 'none' and (not snapshot or evidence not in ('receipt', 'replayed-obsolete'))
    assert sum((r.method, r.url.path) == route for r in api_stub.requests) == looks_up_result
    assert len(set(submissions)) == 1
    assert len(submissions) == (2 if evidence == 'replayed-obsolete' else 1)
    if evidence == 'pending-deletion':
        assert isolate._lease.loss is None


@pytest.mark.parametrize(('status', 'host_lost', 'expected'), [
    (404, False, APIError), (503, False, ServerUnavailableError), (403, True, PermissionDeniedError),
])
def test_cleanup_errors_without_confirmed_loss_or_without_permission_are_still_reported(status, host_lost, expected, configured, api_stub):
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    if host_lost:
        api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.routes['GET', path] = lambda _request: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'))
        with pytest.raises(IsolateLostError):
            isolate.run('work')
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(status)
    with pytest.raises(expected) as caught:
        isolate.kill()
    assert caught.value.status_code == status
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize(('diagnostic', 'explicit', 'error', 'requests'), [
    (503, 202, None, 2), ('not-sent', 202, None, 2), (503, 503, ServerUnavailableError, 2),
    (403, 202, PermissionDeniedError, 1), (202, 202, None, 1),
])
def test_kill_retries_a_transient_diagnostic_delete(diagnostic, explicit, error, requests, configured, api_stub, monkeypatch):  # noqa: PLR0913
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    outcomes = iter((diagnostic, explicit))
    deletes = []
    clock = [100.0]
    timer = SimpleNamespace(monotonic=lambda: 100.0, perf_counter=lambda: clock[0], sleep=sleep)
    monkeypatch.setattr(api_module, 'time', timer)
    monkeypatch.setattr(isolate_module, 'time', timer)

    def submit(request):
        raise httpx.ConnectError('Command submission was not sent.', request=request)

    def delete(request):
        status = next(outcomes)
        deletes.append(status)
        if status == 'not-sent':
            raise httpx.ConnectError('Diagnostic deletion was not sent.', request=request)
        return httpx.Response(status)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['DELETE', path] = delete
    isolate = configured.get(b'state')
    with pytest.raises(ServerUnavailableError):
        isolate.run('work')
    between_deletes = clock[0]
    clock[0] += 0.001  # The explicit DELETE falls within the same tick of the coarse clock.
    if error is None:
        isolate.kill()
    else:
        with pytest.raises(error):
            isolate.kill()
    isolate.kill()
    assert len(deletes) == requests
    assert isolate._lease.could_have_deleted(between_deletes) == (diagnostic in (202, 503))
    assert all(client.is_closed for client in api_stub.clients)


def test_scope_retries_an_interrupted_diagnostic_delete(configured, api_stub):
    configured.settings.retry_attempts = 1
    interruption = KeyboardInterrupt('Interrupted before sending DELETE.')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    confirmed = False
    deletions = []

    def submit(request):
        raise httpx.ConnectError('The command was never sent.', request=request)

    def delete(_request):
        deletions.append(confirmed)
        if not confirmed:
            raise interruption
        return httpx.Response(202)

    api_stub.routes['POST', path + '/commands'] = submit
    api_stub.routes['DELETE', path] = delete
    with configured.scope(state=b'state') as isolate:
        with pytest.raises(KeyboardInterrupt) as caught:
            isolate.run('work')
        assert caught.value is interruption
        confirmed = True

    assert deletions == [False, True]
    assert all(client.is_closed for client in api_stub.clients)


def test_repeated_delete_ack_does_not_reclassify_our_own_deletion(configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    deletions = []
    offset = 0.0

    def submit(request):
        raise httpx.ConnectError('The command request was never sent.', request=request)

    def state(status_code):
        if deletions:
            return httpx.Response(status_code, headers={'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}, json=isolate_payload(
                api_stub, 'destroyed', destroyed_at='2026-12-08T12:00:20.250Z',
            ))
        return httpx.Response(status_code, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def delete(request):
        nonlocal offset
        deletions.append(request)
        if len(deletions) == 1:
            offset = 2.0
            raise httpx.ReadError('The server deleted the isolate before its response was lost.', request=request)
        return state(202)

    monkeypatch.setattr(api_module, 'time', SimpleNamespace(perf_counter=lambda: perf_counter() + offset, sleep=sleep))
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: state(202)
    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['GET', path] = lambda _request: state(200)
    api_stub.routes['DELETE', path] = delete
    with pytest.raises(ServerUnavailableError):
        configured.run('work', state=b'state', infrastructure_retries=1)
    assert len(deletions) == 2
    assert sum(r.url.path == '/v1/isolates' for r in api_stub.requests) == 1


@pytest.mark.parametrize('case', ['fresh-task-destroying', 'kill-live', 'kill-confirmed', 'kill-unavailable'])
def test_provisional_expiry_is_rechecked_before_fresh_work_or_failed_cleanup(case, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    verifying = threading.Event()
    polls = []

    def renew(_request):
        if threading.current_thread() is isolate._lease.thread:
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))
        verifying.set()
        if case == 'fresh-task-destroying':
            return httpx.Response(503)
        return httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})

    def inspect(_request):
        polls.append(True)
        if case == 'kill-unavailable':
            return httpx.Response(503)
        if case == 'kill-live':
            return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=LIVE_EXPIRY))
        if case == 'fresh-task-destroying' and verifying.is_set():
            return httpx.Response(200, json=isolate_payload(api_stub, 'destroying'))
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=PAST_EXPIRY))

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['GET', path] = inspect
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(503)
    assert isolate._lease.stop.wait(2)
    if case == 'fresh-task-destroying':
        with pytest.raises(IsolateLostError) as caught:
            isolate.run('work')
        assert type(caught.value) is IsolateLostError
        isolate.kill()
    elif case == 'kill-confirmed':
        isolate.kill()
        assert isinstance(isolate._lease.loss, IsolateLeaseExpiredError)
    else:
        with pytest.raises(ServerUnavailableError) as caught:
            isolate.kill()
        assert caught.value.status_code == 503
    assert len(polls) == (2 if case in ('fresh-task-destroying', 'kill-confirmed') else 1)
    assert not any(r.url.path.endswith('/commands') for r in api_stub.requests)
    assert all(client.is_closed for client in api_stub.clients)


def test_failed_cleanup_rechecks_expiry_first_discovered_during_cleanup(configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    date = {'Date': 'Tue, 08 Dec 2026 12:00:22 GMT'}
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
    isolate = configured.get(b'state')
    assert isolate._lease.failure is None
    api_stub.routes['DELETE', path] = lambda _request: httpx.Response(503)
    api_stub.routes['GET', path] = lambda _request: httpx.Response(200, headers=date, json=isolate_payload(api_stub, expires_at=SUBSECOND_EXPIRY))
    api_stub.routes['POST', f'{path}/renew'] = lambda _request: httpx.Response(200, headers=date, json=isolate_payload(api_stub))
    with pytest.raises(ServerUnavailableError) as caught:
        isolate.kill()
    assert caught.value.status_code == 503
    assert isolate._lease.loss is None
    assert sum(r.url.path == f'{path}/renew' for r in api_stub.requests) == 1
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('delete_result', [
    'refused', 'read-error', 'connect-error', 'connect-timeout', 'pool-timeout', 'confirmed-loss-receipt', 'receipt-before-send',
    'earlier-finished-at', 'later-finished-at',
])
def test_snapshot_destruction_during_cleanup_uses_the_delete_outcome(delete_result, configured, api_stub, monkeypatch):  # noqa: PLR0915
    initial_error = {
        'read-error': httpx.ReadError, 'connect-error': httpx.ConnectError, 'connect-timeout': httpx.ConnectTimeout, 'pool-timeout': httpx.PoolTimeout,
    }.get(delete_result)
    configured.settings.retry_attempts = 2 if initial_error is not None else 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling = threading.Event()
    deleting = threading.Event()
    observing = threading.Event()
    attempts = []
    timed = delete_result.endswith('finished-at')

    def delete(request):
        attempts.append(request)
        if initial_error is not None and len(attempts) == 1:
            raise initial_error('Unsuccessful first DELETE attempt.', request=request)
        deleting.set()
        assert observing.wait(2)
        if delete_result == 'confirmed-loss-receipt':
            return httpx.Response(202, json=isolate_payload(api_stub, 'destroying', error='agent_lease_expired'))
        if delete_result == 'receipt-before-send' or timed:
            return httpx.Response(202, json=isolate_payload(api_stub, 'destroying'))
        return httpx.Response(403)

    def poll(_request):
        polling.set()
        assert deleting.wait(2)
        headers = {'Date': 'Tue, 08 Dec 2026 12:00:21 GMT'} if timed else {}
        finished_at = {'earlier-finished-at': '2026-12-08T12:00:20.800Z', 'later-finished-at': '2026-12-08T12:00:21.050Z'}.get(delete_result)
        return httpx.Response(200, headers=headers, json={
            'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'obsolete', 'error': None,
            'finished_at': finished_at,
        })

    if timed:
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = poll
    with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=2) as executor:
        attribute = isolate._lease.could_have_deleted

        def attribute_while_deleting(observed_at):
            if delete_result == 'later-finished-at':
                isolate._lease._delete_started_at = observed_at - 1
            elif delete_result == 'earlier-finished-at':
                isolate._lease._delete_started_at = observed_at + 1
            observing.set()
            return attribute(observed_at)

        monkeypatch.setattr(isolate._lease, 'could_have_deleted', attribute_while_deleting)
        if delete_result == 'receipt-before-send':
            original_delete = isolate._api.delete_isolate

            def wait_before_send(*args, **kwargs):
                deleting.set()
                assert observing.wait(2)
                return original_delete(*args, **kwargs)

            monkeypatch.setattr(isolate._api, 'delete_isolate', wait_before_send)
        read = executor.submit(isolate.read)
        assert polling.wait(2)
        destroy = executor.submit(isolate.kill)
        with pytest.raises(IsolateClosedError if delete_result in ('read-error', 'later-finished-at') else IsolateLostError):
            read.result(timeout=3)
        if delete_result in ('confirmed-loss-receipt', 'receipt-before-send') or timed:
            destroy.result(timeout=3)
        else:
            with pytest.raises(PermissionDeniedError):
                destroy.result(timeout=3)
    assert len(attempts) == configured.settings.retry_attempts
    assert all(client.is_closed for client in api_stub.clients)


@pytest.mark.parametrize('action', ['commands', 'snapshots'])
@pytest.mark.parametrize(('cause', 'expected'), [
    (None, IsolateClosedError), ('', IsolateClosedError), ('agent_lease_expired', IsolateLostError),
    ('snapshot_timeout', IsolateLostError), ('known-ttl', IsolateLeaseExpiredError), ('late-ttl', IsolateLeaseExpiredError),
])
def test_preaccept_conflict_distinguishes_explicit_close_from_confirmed_loss(action, cause, expected, configured, api_stub):
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submitting = threading.Event()
    deleted = threading.Event()

    def submit(_request):
        submitting.set()
        assert deleted.wait(2)
        return httpx.Response(409, json={'detail': 'Isolate is not ready'})

    def delete(_request):
        deleted.set()
        return httpx.Response(503 if cause == 'snapshot_timeout' else 202)

    def inspect(_request):
        reason = None if cause in ('known-ttl', 'late-ttl') else cause
        if cause == 'late-ttl':
            isolate._lease.fail(IsolateLeaseExpiredError('The API proved expiry during the diagnostic request.'))
        return httpx.Response(200, json=isolate_payload(api_stub, 'destroying', error=reason))

    api_stub.routes['POST', f'{path}/{action}'] = submit
    api_stub.routes['DELETE', path] = delete
    api_stub.routes['GET', path] = inspect
    operation = isolate.read if action == 'snapshots' else (lambda: isolate.run('work'))
    with ThreadPoolExecutor(max_workers=2) as pool:
        execution = pool.submit(operation)
        try:
            assert submitting.wait(2)
            if cause == 'known-ttl':
                isolate._lease.fail(IsolateLeaseExpiredError('The API already proved expiry.'))
            cleanup = pool.submit(isolate.kill)
            with pytest.raises(expected) as caught:
                execution.result(timeout=2)
            assert type(caught.value) is expected
            cleanup.result(timeout=2)
        finally:
            deleted.set()
    assert sum(r.method == 'GET' and r.url.path == path for r in api_stub.requests) == (2 if expected is IsolateClosedError else 1)


@pytest.mark.parametrize('outcome', ['rejected-command', 'cancelled-command', 'obsolete-snapshot'])
@pytest.mark.parametrize('delivery', ['immediate', 'parse-after-delete', 'body-after-delete'])
def test_own_close_preserves_evidence_received_before_its_delete(outcome, delivery, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.02
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    observing = threading.Event()
    renewing = threading.Event()
    release_renewal = threading.Event()
    delete_started = threading.Event()

    def renew(_request):
        if observing.is_set():
            renewing.set()
            assert release_renewal.wait(2)
        return httpx.Response(200, json=isolate_payload(api_stub))

    def delete(_request):
        delete_started.set()
        return httpx.Response(503)

    class DelayedBody(httpx.SyncByteStream):
        def __init__(self, payload):
            self.content = json.dumps(payload).encode()

        def __iter__(self):
            release_renewal.set()
            assert delete_started.wait(2)
            yield self.content

    def proof(payload):
        observing.set()
        assert isolate._lease.stop.wait(2)
        assert not delete_started.is_set()
        if delivery == 'body-after-delete':
            return httpx.Response(200, stream=DelayedBody(payload))
        return httpx.Response(200, json=payload)

    if delivery == 'parse-after-delete':
        mapping, array = Reply.mapping, Reply.array

        def decode_mapping(reply):
            payload = mapping(reply)
            if payload.get('status') in ('destroying', 'obsolete'):
                release_renewal.set()
                assert delete_started.wait(2)
            return payload

        def decode_array(reply):
            rows = array(reply)
            if any(isinstance(row, dict) and row.get('cancel_reason') == 'isolate_deleted' for row in rows):
                release_renewal.set()
                assert delete_started.wait(2)
            return rows

        monkeypatch.setattr(Reply, 'mapping', decode_mapping)
        monkeypatch.setattr(Reply, 'array', decode_array)

    api_stub.routes['POST', f'{path}/renew'] = renew
    api_stub.routes['DELETE', path] = delete
    if outcome == 'rejected-command':
        api_stub.routes['POST', f'{path}/commands'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.routes['GET', path] = lambda _request: proof(isolate_payload(api_stub, 'destroying', error=None))
    elif outcome == 'cancelled-command':
        api_stub.routes['POST', '/v1/commands/results'] = lambda _request: result(api_stub, 'cancelled', returncode=None)
        api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: proof([{
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'cancelled', 'cancel_reason': 'isolate_deleted',
        }])
    else:
        api_stub.routes['GET', f'/v1/operations/{api_stub.operation_id}'] = lambda _request: proof({
            'id': api_stub.operation_id, 'isolate_id': api_stub.isolate_id, 'kind': 'snapshot', 'status': 'obsolete', 'error': None,
        })
    operation = isolate.read if outcome == 'obsolete-snapshot' else (lambda: isolate.run('work'))
    with ThreadPoolExecutor(max_workers=2) as pool:
        execution = pool.submit(operation)
        try:
            assert renewing.wait(2)
            cleanup = pool.submit(isolate.kill)
            if outcome == 'cancelled-command':
                command = execution.result(timeout=2)
                assert command.status == 'cancelled'
                assert command._isolate_lost
            else:
                with pytest.raises(IsolateLostError):
                    execution.result(timeout=2)
        finally:
            release_renewal.set()
        cleanup.result(timeout=2)
    assert isinstance(isolate._lease.loss, IsolateLostError)
    assert all(client.is_closed for client in api_stub.clients)


def test_terminal_isolate_failure_remains_evidence_after_own_delete(configured, api_stub):
    configured.settings.retry_attempts = 1
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    polling = threading.Event()
    deleted = threading.Event()
    polls = []

    def poll(request):
        polls.extend(json.loads(request.content)['ids'])
        polling.set()
        assert deleted.wait(2)
        return httpx.Response(503)

    def delete(_request):
        deleted.set()
        return httpx.Response(503)

    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['POST', '/v1/commands/statuses'] = lambda _request: httpx.Response(200, json=[{
        'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'isolate_failed', 'cancel_reason': 'isolate_deleted',
    }])
    api_stub.routes['DELETE', path] = delete
    with ThreadPoolExecutor(max_workers=2) as pool:
        execution = pool.submit(isolate.run, 'work')
        assert polling.wait(2)
        cleanup = pool.submit(isolate.kill)
        with pytest.raises(IsolateUnavailableError) as caught:
            execution.result(timeout=2)
        cleanup.result(timeout=2)
    assert type(caught.value) is IsolateUnavailableError
    assert isinstance(caught.value.__cause__, IsolateLostError)
    assert polls == [api_stub.command_id, api_stub.command_id]
    assert all(client.is_closed for client in api_stub.clients)


def test_own_delete_does_not_make_a_successful_replayed_receipt_hide_a_closed_chain(configured, api_stub):
    isolate = configured.get(b'state')
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submitting = threading.Event()
    deleted = threading.Event()
    keys = []

    def submit(request):
        keys.append(request.headers['Idempotency-Key'])
        submitting.set()
        assert deleted.wait(2)
        if len(keys) == 1:
            raise httpx.ReadError('The first command receipt was lost.', request=request)
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'completed', 'cancel_reason': 'isolate_deleted',
        })

    def delete(_request):
        deleted.set()
        return httpx.Response(202)

    api_stub.routes['POST', f'{path}/commands'] = submit
    api_stub.routes['DELETE', path] = delete
    with ThreadPoolExecutor(max_workers=2) as pool:
        chain = pool.submit(isolate.chain, 'first', 'next', exception=True)
        try:
            assert submitting.wait(2)
            cleanup = pool.submit(isolate.kill)
            with pytest.raises(IsolateClosedError):
                chain.result(timeout=2)
            cleanup.result(timeout=2)
        finally:
            deleted.set()
    assert len(keys) == 2
    assert len(set(keys)) == 1
    assert sum(r.url.path == '/v1/commands/results' for r in api_stub.requests) == 1
    assert isolate._lease.loss is None


def test_unknown_allocation_callback_keeps_completed_setup_results(configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    owner = threading.current_thread()
    reporter_id = api_stub.isolate_id
    worker_id, reporter_command, setup_command = (str(uuid4()) for _ in range(3))
    first = threading.Event()
    submitted = []
    expiry = '2026-12-08T12:01:00Z'
    expired_date = 'Tue, 08 Dec 2026 12:01:01 GMT'

    def allocate(_request):
        api_stub.isolate_id = worker_id
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def submit(request):
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        submitted.append((isolate_id, command))
        if command == 'setup next':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        return httpx.Response(202, json={
            'id': reporter_command if command == 'publish' else setup_command, 'isolate_id': isolate_id,
            'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        reply = SimpleNamespace(command_id=command_id)
        if command_id == reporter_command:
            return result(reply, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        assert command_id == setup_command
        return result(reply, stdout='setup output')

    with configured.scope(state=b'state') as reporter:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            ('POST', f'/v1/isolates/{reporter_id}/commands'): submit,
            ('POST', f'/v1/isolates/{worker_id}/commands'): submit,
            ('GET', f'/v1/isolates/{worker_id}'): lambda _: httpx.Response(200, headers={'Date': expired_date}, json=isolate_payload(api_stub, expires_at=expiry)),
            ('DELETE', f'/v1/isolates/{worker_id}'): lambda _: httpx.Response(202, headers={'Date': expired_date}, json=isolate_payload(api_stub, 'destroying', expires_at=expiry)),
            ('POST', '/v1/commands/results'): poll,
            ('POST', '/v1/commands/statuses'): lambda _: httpx.Response(200, json=[{
                'id': setup_command, 'isolate_id': worker_id, 'status': 'completed', 'cancel_reason': None,
            }]),
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })
        configured.prepare = ['setup done', 'setup next']

        def check():
            if threading.current_thread() is owner and not first.is_set():
                first.set()
                with pytest.raises(ServerUnavailableError):
                    reporter.run('publish')
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.run('execute', state=b'state', token=token, infrastructure_retries=1)
    assert type(caught.value) is IsolateUnavailableError
    assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert [output.stdout for output in caught.value.__cause__.results] == ['setup output']
    assert [output.stdout for output in caught.value.results] == ['setup output']
    assert submitted == [(reporter_id, 'publish'), (worker_id, 'setup done'), (worker_id, 'setup next')]


def test_prior_allocation_uncertainty_does_not_poison_a_new_callbacks_retry(configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    owner = threading.current_thread()
    publisher_id = api_stub.isolate_id
    reporter_id, first, replacement = (str(uuid4()) for _ in range(3))
    ids = iter((reporter_id, first, replacement))
    allocated, submitted, active = [], [], []
    publishing = threading.Event()
    get = configured.get

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocated.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        submitted.append((isolate_id, command))
        if command == 'report':
            return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': isolate_id, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if submitted[-1] == (publisher_id, 'publish'):
            return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(api_stub)

    with configured.scope(state=b'state') as publisher:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            **{('POST', f'/v1/isolates/{isolate_id}/commands'): submit for isolate_id in (publisher_id, reporter_id, first, replacement)},
            ('POST', '/v1/commands/results'): poll,
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })

        def publish_in_allocation():
            if threading.current_thread() is owner and not publishing.is_set():
                publishing.set()
                with pytest.raises(ServerUnavailableError):
                    publisher.run('publish')
            return False

        def keep_current(state, token):
            active.clear()
            isolate = get(state, token=token)
            active[:] = [isolate]
            return isolate

        allocation_token = ConditionToken(publish_in_allocation, caching=False, suppress_exceptions=False)
        with configured.scope(state=b'state', token=allocation_token) as reporter:
            def check():
                if threading.current_thread() is owner and active and active[0].get_id().endswith(first):
                    with pytest.raises(APIError) as rejected:
                        reporter.run('report')
                    assert rejected.value.status_code == 409
                    raise InfrastructureError('The reporting check should be retried.')
                return False

            monkeypatch.setattr(configured, 'get', keep_current)
            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            assert configured.run('verify', state=b'state', token=token, infrastructure_retries=1).success
    assert allocated == [reporter_id, first, replacement]
    assert submitted == [(publisher_id, 'publish'), (reporter_id, 'report'), (replacement, 'verify')]


@pytest.mark.parametrize('operation', ['run', 'chain'])
@pytest.mark.parametrize('prior', ['completed', 'metadata', 'other thread'])
def test_scope_allocation_uncertainty_preserves_direct_operation_errors(operation, prior, configured, api_stub):
    configured.settings.retry_attempts = 1
    owner = threading.current_thread()
    reporter_id = api_stub.isolate_id
    primary_id = str(uuid4())
    submitted = []
    reported = False

    def state(identifier, status='ready', **extra):
        return {'id': identifier, 'computer_id': api_stub.computer_id,
                'status': status, 'expires_at': LIVE_EXPIRY, **extra}

    def submit(request):
        identifier = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        submitted.append((identifier, command))
        if command == 'rejected':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': identifier, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if submitted[-1][0] == reporter_id:
            return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(api_stub, stdout='completed')

    with configured.scope(state=b'state') as reporter:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): lambda _: httpx.Response(202, json=state(primary_id)),
            ('POST', f'/v1/isolates/{reporter_id}/commands'): submit,
            ('POST', f'/v1/isolates/{primary_id}/commands'): submit,
            ('GET', f'/v1/isolates/{primary_id}'): lambda _: httpx.Response(200, json=state(primary_id, 'failed', error='agent_lease_expired')),
            ('POST', '/v1/commands/results'): poll,
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })

        def allocate_token():
            nonlocal reported
            if threading.current_thread() is owner and not reported:
                reported = True
                with pytest.raises(ServerUnavailableError):
                    reporter.run('publish')
            return False

        token = ConditionToken(allocate_token, caching=False, suppress_exceptions=False)
        with configured.scope(state=b'state', token=token) as isolate:
            if prior == 'completed':
                assert isolate.run('work').stdout == 'completed'
            elif prior == 'metadata':
                assert isolate.get_benchmarks().single_core is None
            else:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    assert executor.submit(isolate.run, 'work').result(timeout=2).stdout == 'completed'
            with pytest.raises(IsolateLostError) as caught:
                getattr(isolate, operation)('rejected')
            assert type(caught.value) is IsolateLostError

    prior_commands = [] if prior == 'metadata' else [(primary_id, 'work')]
    assert submitted == [(reporter_id, 'publish'), *prior_commands, (primary_id, 'rejected')]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('outcome', [
    'settled-unknown', 'in-flight', 'settled-rejected', 'truncated', 'translated', 'implicit-wrapper',
    'suppressed-wrapper', 'translated-after-audit', 'restored', 'restored-cleared',
])
def test_active_command_token_worker_cannot_replay_an_unconfirmed_publication(entrypoint, outcome, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    reporter_id, first, replacement = api_stub.isolate_id, str(uuid4()), str(uuid4())
    ids = iter((first, replacement))
    allocations, submitted = [], []
    operations = {}
    published = {target: threading.Event() for target in (first, replacement)}
    token_threads = {f'mutacomp-lease-{target}': target for target in published}
    reporting, release_report, cancel_started = (threading.Event() for _ in range(3))
    restoring = outcome in ('restored', 'restored-cleared')
    rewritten = restoring or outcome in ('truncated', 'translated', 'implicit-wrapper', 'suppressed-wrapper', 'translated-after-audit')
    in_flight = outcome == 'in-flight' or rewritten

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        submitted.append((target, command))
        if command == 'publish' and outcome == 'settled-rejected':
            return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})
        operations[command_id] = target, command
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        target, command = operations[command_id]
        if command == 'publish':
            return result(SimpleNamespace(command_id=command_id), stdout=None, stdout_artifact_id=api_stub.artifact_id)
        if command == 'audit':
            return result(SimpleNamespace(command_id=command_id), stdout='audit failed', success=False, returncode=1)
        if target == replacement and outcome != 'settled-unknown':
            if rewritten:
                assert published[target].wait(2)
            return result(SimpleNamespace(command_id=command_id))
        finished = reporting if in_flight else cancel_started
        assert finished.wait(2)
        return result(SimpleNamespace(command_id=command_id), stdout='verification failed', success=False, returncode=1)

    def log(_request):
        reporting.set()
        if in_flight:
            assert release_report.wait(3)
        return httpx.Response(503)

    def cancel(request):
        command_id, = json.loads(request.content)['ids']
        target, _ = operations[command_id]
        cancel_started.set()
        return httpx.Response(202, json=[{
            'id': command_id, 'isolate_id': target, 'status': 'cancel_requested',
        }])

    with configured.scope(state=b'state') as reporter:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            **{('POST', f'/v1/isolates/{target}/commands'): submit for target in (reporter_id, first, replacement)},
            ('GET', f'/v1/isolates/{reporter_id}'): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json={
                **isolate_payload(api_stub), 'id': reporter_id,
            }),
            ('POST', '/v1/commands/results'): poll,
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): log,
            ('POST', '/v1/commands/cancel'): cancel,
        })

        def check_token():
            target = token_threads.get(threading.current_thread().name)
            if target is not None and not published[target].is_set() and (target == first or outcome == 'settled-unknown' or rewritten):
                with pytest.raises(APIError if outcome == 'settled-rejected' else ServerUnavailableError):
                    reporter.run('publish')
                published[target].set()
                return not in_flight
            return False

        if rewritten:
            perform = getattr(MutacompIsolate, entrypoint)

            def report_failure(isolate, *args, **kwargs):
                try:
                    return perform(isolate, *args, **kwargs)
                except InfrastructureError as failure:
                    traceback = None
                    if restoring:
                        traceback = failure.__traceback__
                        if outcome == 'restored-cleared':
                            clear_frames(traceback)
                        with pytest.raises(InfrastructureError):
                            perform(isolate, 'audit', exception=failure)
                    release_report.set()
                    assert published[first].wait(2)
                    if outcome == 'translated':
                        raise InfrastructureError('The verification failed.') from failure
                    if outcome == 'implicit-wrapper':
                        raise InfrastructureError('The verification failed.')  # noqa: B904 - Exercise Python's implicit exception context.
                    if outcome == 'suppressed-wrapper':
                        raise InfrastructureError('The verification failed.') from None
                    if outcome == 'translated-after-audit':
                        translated = InfrastructureError('The verification failed.')
                        translated.__cause__ = failure
                        return perform(isolate, 'audit', exception=translated)
                    raise failure.with_traceback(traceback) from None

            monkeypatch.setattr(MutacompIsolate, entrypoint, report_failure)
        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        failure = None
        try:
            getattr(configured, entrypoint)('verify', state=b'state', token=token, exception=InfrastructureError, infrastructure_retries=1)
        except (InfrastructureError, IsolateUnavailableError) as caught:
            failure = caught
        finally:
            release_report.set()
            if in_flight:
                assert published[first].wait(2)

    if outcome == 'settled-rejected':
        assert failure is None
        assert submitted == [(first, 'verify'), (reporter_id, 'publish'), (replacement, 'verify')]
        assert allocations == [first, replacement]
        return
    expected = [(first, 'verify'), (reporter_id, 'publish')]
    if restoring or outcome == 'translated-after-audit':
        expected.append((first, 'audit'))
    assert submitted == expected, (allocations, submitted)
    assert allocations == [first]
    assert type(failure) is IsolateUnavailableError
    assert isinstance(failure.__cause__, InfrastructureError)
    expected_output = ['audit failed'] if outcome == 'translated-after-audit' else ['verification failed']
    assert [step.stdout for step in failure.results] == ([] if outcome == 'suppressed-wrapper' else expected_output)


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_unknown_allocation_callback_retains_results_when_lease_lapses_after_setup(entrypoint, configured, api_stub, tracked_leases):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 0.035
    owner = threading.current_thread()
    reporter_id = api_stub.isolate_id
    worker_id, reporter_command, setup_command = (str(uuid4()) for _ in range(3))
    first, setup_poll = threading.Event(), threading.Event()
    submitted, allocations = [], []
    expiry = '2026-12-08T12:01:00Z'
    expired_date = 'Tue, 08 Dec 2026 12:01:01 GMT'

    def allocate(_request):
        api_stub.isolate_id = worker_id
        allocations.append(worker_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, expires_at=expiry))

    def submit(request):
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        submitted.append((isolate_id, command))
        return httpx.Response(202, json={
            'id': reporter_command if command == 'publish' else setup_command, 'isolate_id': isolate_id,
            'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def renew(_request):
        assert setup_poll.wait(2)
        return httpx.Response(409, headers={'Date': expired_date}, json={'detail': 'Isolate is no longer renewable'})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        reply = SimpleNamespace(command_id=command_id)
        if command_id == reporter_command:
            return result(reply, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        assert command_id == setup_command
        setup_poll.set()
        assert tracked_leases[1].stop.wait(2)
        return result(reply, stdout='setup output')

    with configured.scope(state=b'state') as reporter:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            ('POST', f'/v1/isolates/{reporter_id}/commands'): submit,
            ('POST', f'/v1/isolates/{reporter_id}/renew'): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json={**isolate_payload(api_stub), 'id': reporter_id}),
            ('GET', f'/v1/isolates/{reporter_id}'): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json={**isolate_payload(api_stub), 'id': reporter_id}),
            ('POST', f'/v1/isolates/{worker_id}/commands'): submit,
            ('POST', f'/v1/isolates/{worker_id}/renew'): renew,
            ('GET', f'/v1/isolates/{worker_id}'): lambda _: httpx.Response(200, headers={'Date': expired_date}, json=isolate_payload(api_stub, expires_at=expiry)),
            ('DELETE', f'/v1/isolates/{worker_id}'): lambda _: httpx.Response(202, headers={'Date': expired_date}, json=isolate_payload(api_stub, 'destroying', expires_at=expiry)),
            ('POST', '/v1/commands/results'): poll,
            ('POST', '/v1/commands/statuses'): lambda _: httpx.Response(200, json=[{
                'id': setup_command, 'isolate_id': worker_id, 'status': 'completed', 'cancel_reason': None,
            }]),
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })
        configured.prepare = ['setup done']

        def check():
            if threading.current_thread() is owner and not first.is_set():
                first.set()
                with pytest.raises(ServerUnavailableError):
                    reporter.run('publish')
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateUnavailableError) as caught:
            getattr(configured, entrypoint)('execute', state=b'state', token=token, infrastructure_retries=1)
    assert type(caught.value) is IsolateUnavailableError
    assert isinstance(caught.value.__cause__, IsolateLeaseExpiredError)
    assert [output.stdout for output in caught.value.__cause__.results] == ['setup output']
    assert [output.stdout for output in caught.value.results] == ['setup output']
    assert allocations == [worker_id]
    assert submitted == [(reporter_id, 'publish'), (worker_id, 'setup done')]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('concurrent', [False, True])
def test_allocation_uncertainty_keeps_the_policy_result(entrypoint, concurrent, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    reporter_id = api_stub.isolate_id
    main_id = str(uuid4())
    submitted, allocations = [], []
    operations = {}
    owner = threading.current_thread()
    published = False
    active = []
    get = configured.get

    def remember(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def allocate(_):
        api_stub.isolate_id = main_id
        allocations.append(main_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        operations[command_id] = target, command
        submitted.append((target, command))
        return httpx.Response(202, json={'id': command_id, 'isolate_id': target, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        target, command = operations[command_id]
        if target == reporter_id:
            return result(SimpleNamespace(command_id=command_id), stdout=None, stdout_artifact_id=api_stub.artifact_id)
        if command == 'audit':
            return result(SimpleNamespace(command_id=command_id), stdout='audit output')
        return result(SimpleNamespace(command_id=command_id), stdout='verification diagnostic', success=False, returncode=1)

    with configured.scope(state=b'state') as reporter:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            ('POST', f'/v1/isolates/{reporter_id}/commands'): submit,
            ('POST', f'/v1/isolates/{main_id}/commands'): submit,
            ('GET', f'/v1/isolates/{reporter_id}'): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json={**isolate_payload(api_stub), 'id': reporter_id}),
            ('POST', '/v1/commands/results'): poll,
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })

        def check():
            nonlocal published
            if threading.current_thread() is owner and not published:
                published = True
                with pytest.raises(ServerUnavailableError):
                    reporter.run('publish')
            return False

        class ReportError(RuntimeError):
            def __init__(self, _message):
                with ThreadPoolExecutor(max_workers=1) as work:
                    assert work.submit(active[0].run, 'audit').result(timeout=2).stdout == 'audit output'
                raise InfrastructureError('Log routing should be retried.')

        monkeypatch.setattr(configured, 'get', remember)
        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateUnavailableError) as caught:
            getattr(configured, entrypoint)('verify', state=b'state', token=token, exception=ReportError if concurrent else InfrastructureError, infrastructure_retries=1)
    assert type(caught.value) is IsolateUnavailableError
    assert type(caught.value.__cause__) is InfrastructureError
    assert [(step.returncode, step.stdout) for step in caught.value.results] == [(1, 'verification diagnostic')]
    assert allocations == [main_id]
    assert submitted == [(reporter_id, 'publish'), (main_id, 'verify')] + ([(main_id, 'audit')] if concurrent else [])


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_denied_cleanup_reports_its_own_failed_command(entrypoint, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    active, commands = [], []
    command_by_id = {}
    get = configured.get
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def remember(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def submit(request):
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        commands.append(command)
        command_by_id[command_id] = command
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        row = SimpleNamespace(command_id=command_id)
        if command_by_id[command_id] == 'audit':
            return result(row, stdout='audit output')
        return result(row, stdout='verification diagnostic', success=False, returncode=1)

    api_stub.routes['POST', path + '/commands'] = submit
    api_stub.routes['POST', '/v1/commands/results'] = poll
    api_stub.routes['DELETE', path] = lambda _: httpx.Response(403)
    monkeypatch.setattr(configured, 'get', remember)

    class ReportError(RuntimeError):
        def __init__(self, _message):
            with ThreadPoolExecutor(max_workers=1) as work:
                assert work.submit(active[0].run, 'audit').result(timeout=2).stdout == 'audit output'
            raise ValueError('Verification failed and the reporting backend rejected the request.')

    with pytest.raises(PermissionDeniedError) as caught:
        getattr(configured, entrypoint)('verify', state=b'state', exception=ReportError, infrastructure_retries=1)
    assert type(caught.value.__context__) is ValueError
    assert [(step.returncode, step.stdout) for step in caught.value.results] == [(1, 'verification diagnostic')]
    assert commands == ['verify', 'audit']


@pytest.mark.parametrize('settle_at', ['before-result', 'before-next-command'])
def test_completed_worker_token_without_side_effects_does_not_block_later_lease_retry(settle_at, configured, api_stub, tracked_leases):  # noqa: PLR0915
    configured.settings.renew_interval = 60
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    ids = iter((first, replacement))
    owner = threading.current_thread()
    evaluating, release, first_result = (threading.Event() for _ in range(3))
    submitted, allocated = [], []
    commands = {}
    expiry = '2026-12-08T12:01:00Z'
    expired = {'Date': 'Tue, 08 Dec 2026 12:01:01 GMT'}
    path = f'/v1/isolates/{first}'

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocated.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, expires_at=expiry if api_stub.isolate_id == first else LIVE_EXPIRY,
        ))

    def submit(request):
        command = json.loads(request.content)['command']
        target = request.url.path.split('/')[-2]
        submitted.append((target, command))
        if target == first and command == 'next':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        command_id = str(uuid4())
        commands[command_id] = target, command
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': target, 'queued_deadline': LIVE_EXPIRY, 'status': 'queued',
        })

    def finish_worker_check():
        release.set()
        deadline = perf_counter() + 2
        while perf_counter() < deadline:
            lease = tracked_leases[0]
            with lease.lock:
                if not lease._checking_token:
                    return
            sleep(0.001)
        raise AssertionError('The pure cancellation predicate did not finish.')

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        target, command = commands[command_id]
        if target == first and command == 'first':
            assert evaluating.wait(2)
            if settle_at == 'before-result':
                finish_worker_check()
            first_result.set()
        return result(SimpleNamespace(command_id=command_id), stdout=command)

    def statuses(request):
        command_id, = json.loads(request.content)['ids']
        target, _ = commands[command_id]
        return httpx.Response(200, json=[{'id': command_id, 'isolate_id': target, 'status': 'completed', 'cancel_reason': None}])

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'{path}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('GET', path): lambda _: httpx.Response(200, headers=expired, json=isolate_payload(api_stub, expires_at=expiry)),
        ('DELETE', path): lambda _: httpx.Response(202, headers=expired, json=isolate_payload(api_stub, 'destroying', expires_at=expiry)),
        ('POST', '/v1/commands/results'): poll,
        ('POST', '/v1/commands/statuses'): statuses,
    })

    def check_token():
        thread = threading.current_thread()
        if thread is owner and first_result.is_set() and not release.is_set():
            finish_worker_check()
        if thread.name == f'mutacomp-lease-{first}' and not evaluating.is_set():
            evaluating.set()
            assert release.wait(2)
        return False

    try:
        outputs = configured.chain('first', 'next', state=b'state', token=ConditionToken(check_token, caching=False, suppress_exceptions=False), infrastructure_retries=1)
    finally:
        release.set()
    assert [output.stdout for output in outputs] == ['first', 'next']
    assert allocated == [first, replacement]
    assert submitted == [(first, 'first'), (first, 'next'), (replacement, 'first'), (replacement, 'next')]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('settle_at', ['policy', 'delete'])
def test_callback_settles_before_its_failure_policy_requests_a_retry(entrypoint, settle_at, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    entered, release, settled = (threading.Event() for _ in range(3))
    allocations = []
    owner = threading.current_thread()
    poll_token = _Lease._poll_token

    def allocate(_request):
        api_stub.isolate_id = next(identifiers)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def poll(request):
        assert json.loads(request.content)['ids'] == [api_stub.command_id]
        if api_stub.isolate_id == first:
            assert entered.wait(2)
            return result(api_stub, success=False, returncode=1)
        return result(api_stub, stdout='retried')

    def check_token():
        if threading.current_thread() is not owner and threading.current_thread().name == 'mutacomp-lease-' + first:
            entered.set()
            assert release.wait(2)
        return False

    def record_settlement(lease):
        value = poll_token(lease)
        if lease.isolate_id == first and entered.is_set() and release.is_set():
            settled.set()
        return value

    class ReportError(RuntimeError):
        def __init__(self, _message):
            if settle_at == 'policy':
                release.set()
                assert settled.wait(2)
            raise InfrastructureError('A deliberate retry after the callback settled.')

    def delete(_request):
        if settle_at == 'delete':
            release.set()
            assert settled.wait(2)
        return httpx.Response(202, json=isolate_payload(api_stub, 'destroying'))

    api_stub.routes.update({
        ('DELETE', f'/v1/isolates/{first}'): delete,
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'/v1/isolates/{first}/commands'): lambda _: httpx.Response(202, json={
            'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY,
        }),
        ('POST', '/v1/commands/results'): poll,
    })
    monkeypatch.setattr(_Lease, '_poll_token', record_settlement)
    token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
    try:
        getattr(configured, entrypoint)('verify', state=b'state', token=token, exception=ReportError, infrastructure_retries=1)
    finally:
        release.set()
    assert allocations == [first, replacement]


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('followup', [
    'diagnose', 'background-diagnose', 'cleared-frames', 'subclass-cleared-frames', 'two-failures', 'replace-details',
    'reuse-error', 'raise-copy', 'reuse-copy', 'restored-traceback', 'wrapped-cause',
])
def test_scope_diagnostic_keeps_the_result_of_the_operation_that_raised(entrypoint, followup, configured, api_stub):  # noqa: PLR0915
    command_ids, commands = {}, []
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        commands.append(command)
        command_ids[command_id] = command
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        reply = SimpleNamespace(command_id=command_id)
        if command_ids[command_id] == 'audit':
            second_fails = followup in ('reuse-error', 'reuse-copy', 'restored-traceback', 'two-failures')
            return result(reply, stdout='independent diagnostic', success=not second_fails, returncode=int(second_fails))
        return result(reply, stdout='verification failed', success=False, returncode=1)

    api_stub.routes.update({
        ('POST', path + '/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('DELETE', path): lambda _: httpx.Response(403),
    })

    original = None

    def execute():
        nonlocal original
        with configured.scope(state=b'state') as isolate:
            try:
                verify = getattr(isolate, entrypoint)
                policy = VerifyError if followup in ('subclass-cleared-frames', 'restored-traceback', 'wrapped-cause') else ValueError
                if followup == 'background-diagnose':
                    with ThreadPoolExecutor(max_workers=1) as worker:
                        worker.submit(verify, 'verify', exception=policy).result(timeout=2)
                else:
                    verify('verify', exception=policy)
            except ValueError as error:
                original = copy(error) if followup in ('raise-copy', 'reuse-copy') else error
                if followup in ('cleared-frames', 'subclass-cleared-frames', 'two-failures'):
                    clear_frames(error.__traceback__)
                if followup == 'replace-details':
                    error.__dict__ = {'step': 'verification'}
                if followup != 'two-failures':
                    if followup in ('reuse-error', 'reuse-copy'):
                        isolate.run('audit', exception=original)
                    if followup == 'restored-traceback':
                        traceback = error.__traceback__
                        with pytest.raises(VerifyError, match='verify'):
                            isolate.run('audit', exception=original)
                        raise original.with_traceback(traceback) from None
                    assert isolate.run('audit').stdout == 'independent diagnostic'
                    if followup == 'raise-copy':
                        raise original from None
                    if followup == 'wrapped-cause':
                        original = RuntimeError('Verification step failed.')
                        raise original from error
                    raise

            with pytest.raises(ValueError, match='audit'):
                isolate.run('audit', exception=ValueError)
            raise original

    with pytest.raises(PermissionDeniedError) as caught:
        execute()
    assert caught.value.__context__ is original
    if followup == 'wrapped-cause':
        assert isinstance(original.__cause__, VerifyError)
    if followup == 'replace-details':
        assert vars(original) == {'step': 'verification'}
    expected = 'independent diagnostic' if followup in ('raise-copy', 'reuse-error', 'reuse-copy') else 'verification failed'
    assert [output.stdout for output in caught.value.results] == [expected]
    assert commands == ['verify', 'audit']


@pytest.mark.parametrize('nested', ['run', 'chain'])
@pytest.mark.parametrize('audit', [False, True])
def test_denied_cleanup_keeps_completed_outer_results_after_a_nested_failure_policy(nested, audit, configured, api_stub):
    owner = threading.current_thread()
    configured.settings.retry_attempts = 1
    commands = []
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def submit(request):
        command = json.loads(request.content)['command']
        identifier = str(uuid4())
        commands.append((identifier, command))
        return httpx.Response(202, json={
            'id': identifier, 'isolate_id': api_stub.isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        name = dict(commands)[command_id]
        return result(SimpleNamespace(command_id=command_id), stdout=name, success=name != 'verify', returncode=int(name == 'verify'))

    api_stub.routes.update({
        ('POST', f'{path}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('DELETE', path): lambda _: httpx.Response(403),
    })

    def execute():
        with configured.scope(state=b'state') as isolate:
            class ReportError(ValueError):
                def __init__(self, message):
                    if audit:
                        with ThreadPoolExecutor(max_workers=1) as executor:
                            assert executor.submit(isolate.run, 'audit').result(timeout=2).success
                    super().__init__(message)

            def condition():
                if threading.current_thread() is owner and [name for _, name in commands] == ['first']:
                    getattr(isolate, nested)('verify', exception=ReportError)
                return False

            isolate.chain('first', 'never submitted', token=ConditionToken(condition, caching=False, suppress_exceptions=False))

    with pytest.raises(PermissionDeniedError) as caught:
        execute()

    assert isinstance(caught.value.__context__, ValueError)
    assert [item.stdout for item in caught.value.results] == ['first', 'verify']
    assert [name for _, name in commands] == ['first', 'verify'] + (['audit'] if audit else [])


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_settled_worker_callback_with_confirmed_foreign_work_cannot_replay(entrypoint, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    reporter, first, replacement = api_stub.isolate_id, str(uuid4()), str(uuid4())
    ids = iter((first, replacement))
    entered = {target: threading.Event() for target in (first, replacement)}
    release = {target: threading.Event() for target in entered}
    settled = {target: threading.Event() for target in entered}
    worker_targets = {f'mutacomp-lease-{target}': target for target in entered}
    original_poll_token = _Lease._poll_token
    allocations, submitted = [], []
    commands = {}

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        commands[command_id] = target, command
        submitted.append((target, command))
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        target, command = commands[command_id]
        row = SimpleNamespace(command_id=command_id)
        if command == 'publish':
            return result(row, stdout='publication committed')
        assert entered[target].wait(2)
        return result(row, stdout='verification failed', success=False, returncode=1)

    def record_settlement(lease):
        value = original_poll_token(lease)
        if lease.isolate_id in settled and entered[lease.isolate_id].is_set() and release[lease.isolate_id].is_set():
            settled[lease.isolate_id].set()
        return value

    with configured.scope(state=b'state') as publisher:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            **{('POST', f'/v1/isolates/{target}/commands'): submit for target in (reporter, first, replacement)},
            ('POST', '/v1/commands/results'): poll,
        })
        monkeypatch.setattr(_Lease, '_poll_token', record_settlement)

        def check_token():
            target = worker_targets.get(threading.current_thread().name)
            if target is not None and not entered[target].is_set():
                assert publisher.run('publish').stdout == 'publication committed'
                entered[target].set()
                assert release[target].wait(2)
            return False

        class VerifyError(RuntimeError):
            def __init__(self, _message):
                target = api_stub.isolate_id
                release[target].set()
                assert settled[target].wait(2)
                raise InfrastructureError('The reporting routing must be retried.')

        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        failure = None
        try:
            getattr(configured, entrypoint)('verify', state=b'state', token=token, exception=VerifyError, infrastructure_retries=1)
        except (InfrastructureError, IsolateUnavailableError) as caught:
            failure = caught
        finally:
            for event in release.values():
                event.set()

    assert submitted == [(first, 'verify'), (reporter, 'publish')]
    assert allocations == [first]
    assert type(failure) is IsolateUnavailableError
    assert isinstance(failure.__cause__, InfrastructureError)
    assert [step.stdout for step in failure.results] == ['verification failed']


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('caller_loss', [False, True])
def test_scope_cleanup_keeps_the_constructor_commands_explicit_interruption_cause(entrypoint, caller_loss, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    active, submitted = [], []
    commands = {}
    get = configured.get
    path = f'/v1/isolates/{api_stub.isolate_id}'

    def remember(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def submit(request):
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        submitted.append(command)
        commands[command_id] = command
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        row = SimpleNamespace(command_id=command_id)
        if commands[command_id] == 'verify':
            return result(row, stdout='verification failed', success=False, returncode=1)
        return result(row, 'isolate_failed', returncode=None, error='agent_lease_expired', stdout='report interrupted')

    monkeypatch.setattr(configured, 'get', remember)
    api_stub.routes.update({
        ('POST', f'{path}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('DELETE', path): lambda _: httpx.Response(403),
        ('GET', path): lambda _: httpx.Response(200, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired')),
    })

    class VerifyError(RuntimeError):
        def __init__(self, message):
            try:
                active[0].run('report', exception=True)
            except NotSuccessfulRunError as error:
                if caller_loss:
                    raise IsolateLostError(message) from error.__cause__
                raise
            super().__init__(message)

    with pytest.raises(PermissionDeniedError) as caught:
        getattr(configured, entrypoint)('verify', state=b'state', exception=VerifyError, infrastructure_retries=1)

    assert submitted == ['verify', 'report']
    assert [step.stdout for step in caught.value.results] == ['verification failed', 'report interrupted']
    assert isinstance(caught.value.__cause__, IsolateChainInterruptedError)
    assert isinstance(caught.value.__cause__.__cause__, IsolateLostError)
    assert isinstance(caught.value.__context__, IsolateLostError if caller_loss else NotSuccessfulRunError)
    assert caught.value.__context__.__cause__ is caught.value.__cause__


def test_a_long_lived_scope_does_not_retain_discarded_command_errors(configured, api_stub):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}/commands'
    refs = []

    def rejected(_request):
        return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})

    api_stub.routes['POST', path] = rejected
    with configured.scope(state=b'state') as isolate:
        for _ in range(5):
            with pytest.raises(APIError) as caught:
                isolate.run('not admitted yet')
            assert caught.value.status_code == 409
            refs.append(weakref.ref(caught.value))
            del caught

        del api_stub.routes['POST', path]
        assert isolate.run('still available').success
        gc.collect()
        assert all(reference() is None for reference in refs)


@pytest.mark.parametrize(('failure', 'start'), [
    ('lease', 'during'), ('wrapped-lease', 'during'), ('artifact-read', 'during'),
    ('lease', 'before-submitting'), ('artifact-read', 'after-first-step'),
])
def test_delete_denial_keeps_results_from_a_consumed_background_failure(failure, start, configured, api_stub):
    configured.settings.retry_attempts = 1
    owner = threading.current_thread()
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submitted = []
    waiting, resume = threading.Event(), threading.Event()

    def submit(request):
        command = json.loads(request.content)['command']
        submitted.append(command)
        if command == 'inner-next' and failure == 'lease':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={
            'id': api_stub.command_id, 'isolate_id': api_stub.isolate_id, 'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(_request):
        if submitted[-1] == 'inner-next':
            if failure == 'artifact-read':
                return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
            return result(api_stub, 'isolate_failed', returncode=None, error='agent_lease_expired', stdout=submitted[-1])
        return result(api_stub, stdout=submitted[-1])

    api_stub.routes.update({
        ('POST', f'{path}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        ('DELETE', path): lambda _: httpx.Response(403),
    })
    if failure != 'artifact-read':
        api_stub.routes['GET', path] = lambda _: httpx.Response(
            200, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub, 'failed', error='agent_lease_expired'),
        )

    def execute():
        with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as executor:
            def background():
                worker = threading.current_thread()

                def pause():
                    steps = ['inner-first'] if start == 'after-first-step' else []
                    if threading.current_thread() is worker and submitted == steps and not waiting.is_set():
                        waiting.set()
                        assert resume.wait(2)
                    return False

                return isolate.chain('inner-first', 'inner-next', token=ConditionToken(pause, caching=False, suppress_exceptions=False))

            pending = executor.submit(background) if start != 'during' else None
            started = ['inner-first', 'outer-first'] if start == 'after-first-step' else ['outer-first']

            def check():
                if threading.current_thread() is owner and submitted == started:
                    resume.set()
                    future = pending if pending is not None else executor.submit(isolate.chain, 'inner-first', 'inner-next', exception=failure == 'wrapped-lease')
                    future.result(timeout=2)
                return False

            try:
                if pending is not None:
                    assert waiting.wait(2)
                isolate.chain('outer-first', 'outer-next', token=ConditionToken(check, caching=False, suppress_exceptions=False))
            finally:
                resume.set()

    with pytest.raises(PermissionDeniedError) as caught:
        execute()

    order = ['inner-first', 'outer-first'] if start == 'after-first-step' else ['outer-first', 'inner-first']
    assert submitted == [*order, 'inner-next']
    prefix = ['outer-first', 'inner-first'] + (['inner-next'] if failure == 'wrapped-lease' else [])
    expected = ServerUnavailableError if failure == 'artifact-read' else IsolateChainInterruptedError
    assert isinstance(caught.value.__cause__, expected)
    assert [step.stdout for step in caught.value.__cause__.results] == prefix
    assert [step.stdout for step in caught.value.results] == prefix


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_worker_cannot_hide_completed_publication_at_the_poll_transition(entrypoint, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    reporter, first, replacement = api_stub.isolate_id, str(uuid4()), str(uuid4())
    ids = iter((first, replacement))
    entered = {target: threading.Event() for target in (first, replacement)}
    release = {target: threading.Event() for target in entered}
    settled = {target: threading.Event() for target in entered}
    worker_targets = {f'mutacomp-lease-{target}': target for target in entered}
    original_poll_token = _Lease._poll_token
    original_get = _CommandUncertainty.__getattribute__
    tracked = {}
    raced = set()
    owner = threading.current_thread()
    allocations, submitted = [], []
    commands = {}

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        commands[command_id] = target, command
        submitted.append((target, command))
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        target, command = commands[command_id]
        row = SimpleNamespace(command_id=command_id)
        if command == 'publish':
            return result(row, stdout='publication committed')
        assert entered[target].wait(2)
        return result(row, stdout='verification failed', success=False, returncode=1)

    def record_settlement(lease):
        if lease.isolate_id in entered and lease.pending is not None:
            tracked[lease.pending.callback_uncertainty] = lease.isolate_id
        value = original_poll_token(lease)
        if lease.isolate_id in settled and entered[lease.isolate_id].is_set() and release[lease.isolate_id].is_set():
            settled[lease.isolate_id].set()
        return value

    def read_uncertainty(uncertainty, name):
        value = original_get(uncertainty, name)
        if name == 'unconfirmed' and threading.current_thread() is owner and uncertainty in tracked and uncertainty not in raced:
            raced.add(uncertainty)
            target = tracked[uncertainty]
            assert entered[target].is_set()
            release[target].set()
            assert settled[target].wait(2)
        return value

    with configured.scope(state=b'state') as publisher:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            **{('POST', f'/v1/isolates/{target}/commands'): submit for target in (reporter, first, replacement)},
            ('POST', '/v1/commands/results'): poll,
        })
        monkeypatch.setattr(_Lease, '_poll_token', record_settlement)
        monkeypatch.setattr(_CommandUncertainty, '__getattribute__', read_uncertainty)

        def check_token():
            target = worker_targets.get(threading.current_thread().name)
            if target is not None and not entered[target].is_set():
                assert publisher.run('publish').stdout == 'publication committed'
                entered[target].set()
                assert release[target].wait(2)
            return False

        class VerifyError(RuntimeError):
            def __init__(self, _message):
                target = api_stub.isolate_id
                release[target].set()
                assert settled[target].wait(2)
                raise InfrastructureError('The reporting routing must be retried.')

        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        failure = None
        try:
            getattr(configured, entrypoint)('verify', state=b'state', token=token, exception=VerifyError, infrastructure_retries=1)
        except (InfrastructureError, IsolateUnavailableError) as caught:
            failure = caught
        finally:
            for event in release.values():
                event.set()

    assert raced
    assert submitted == [(first, 'verify'), (reporter, 'publish')]
    assert allocations == [first]
    assert type(failure) is IsolateUnavailableError
    assert isinstance(failure.__cause__, InfrastructureError)
    assert [step.stdout for step in failure.results] == ['verification failed']


class DiagnosticScratch:
    pass


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('policy', [True, ValueError])
def test_handled_command_errors_do_not_accumulate_in_an_open_scope(entrypoint, policy, configured, api_stub, monkeypatch):
    successful = False
    results = []
    build_result = MutacompIsolate._result

    def observe(isolate, *args):
        completed = build_result(isolate, *args)
        if not completed.success:
            results.append(weakref.ref(completed))
        return completed

    monkeypatch.setattr(MutacompIsolate, '_result', observe)
    api_stub.routes['POST', '/v1/commands/results'] = lambda _: result(api_stub, success=successful, returncode=int(not successful))

    def run_and_continue(isolate):
        scratch = DiagnosticScratch()
        failure = True if policy is True else policy('Verification failed.')
        if isinstance(failure, BaseException):
            vars(failure)['diagnostic'] = scratch
        try:
            getattr(isolate, entrypoint)('verify', exception=failure)
        except (NotSuccessfulRunError, ValueError):
            pass
        else:
            pytest.fail('Expected verification to fail.')
        return weakref.ref(scratch)

    with configured.scope(state=b'state') as isolate:
        refs = [run_and_continue(isolate) for _ in range(6)]
        assert len(results) == len(refs)
        successful = True
        assert isolate.run('audit').success
        gc.collect()
        assert all(reference() is None for reference in (*refs, *results))



def test_denied_cleanup_excludes_a_foreign_callback_failure_prefix(configured, api_stub):
    configured.settings.retry_attempts = 1
    foreign_id, outer_id = api_stub.isolate_id, str(uuid4())
    owner = threading.current_thread()
    submitted, known = [], {}

    def allocate(_request):
        api_stub.isolate_id = outer_id
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        command = json.loads(request.content)['command']
        submitted.append(command)
        if command == 'foreign-next':
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        command_id = str(uuid4())
        known[command_id] = command
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        return result(SimpleNamespace(command_id=command_id), stdout=known[command_id])

    with configured.scope(state=b'state') as foreign:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            ('POST', f'/v1/isolates/{foreign_id}/commands'): submit,
            ('POST', f'/v1/isolates/{outer_id}/commands'): submit,
            ('GET', f'/v1/isolates/{foreign_id}'): lambda _: httpx.Response(
                200, json={**isolate_payload(api_stub, 'failed', error='agent_lease_expired'), 'id': foreign_id},
            ),
            ('POST', '/v1/commands/results'): poll,
            ('DELETE', f'/v1/isolates/{outer_id}'): lambda _: httpx.Response(403),
        })

        def check():
            if threading.current_thread() is owner and submitted == ['outer-first']:
                foreign.chain('foreign-first', 'foreign-next')
            return False

        def execute():
            with configured.scope(state=b'state') as outer:
                token = ConditionToken(check, caching=False, suppress_exceptions=False)
                outer.chain('outer-first', 'outer-next', token=token)

        with pytest.raises(PermissionDeniedError) as caught:
            execute()

    assert [step.stdout for step in caught.value.results] == ['outer-first']
    assert caught.value.__cause__ is None
    foreign_interruption = caught.value.__context__
    assert isinstance(foreign_interruption, IsolateChainInterruptedError)
    assert [step.stdout for step in foreign_interruption.results] == ['foreign-first']
    assert submitted == ['outer-first', 'foreign-first', 'foreign-next']


@pytest.mark.parametrize('during_chain', [False, True])
def test_delete_denial_does_not_attach_an_earlier_work_items_interruption(during_chain, configured, api_stub):
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    path = f'/v1/isolates/{api_stub.isolate_id}'
    submitted = []
    commands = {}

    def submit(request):
        command = json.loads(request.content)['command']
        submitted.append(command)
        command_id = str(uuid4())
        commands[command_id] = command
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': api_stub.isolate_id,
            'status': 'queued', 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        reply = SimpleNamespace(command_id=command_id)
        if commands[command_id] == 'earlier next':
            return result(reply, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(reply, stdout='earlier output' if commands[command_id] == 'earlier first' else 'current output')

    api_stub.routes.update({
        ('POST', f'{path}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        ('DELETE', path): lambda _: httpx.Response(403),
    })
    earlier = None
    owner = threading.current_thread()
    initial = ['earlier first', 'earlier next']
    expected = [*initial, 'current first'] if during_chain else initial

    def execute():
        nonlocal earlier
        with configured.scope(state=b'state') as isolate:
            with pytest.raises(ServerUnavailableError) as original:
                isolate.chain('earlier first', 'earlier next')
            earlier = original.value
            assert [output.stdout for output in earlier.results] == ['earlier output']

            def check():
                if threading.current_thread() is owner and submitted == expected:
                    raise original.value
                return False

            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            if during_chain:
                isolate.chain('current first', 'never submitted', token=token)
            else:
                isolate.run('never submitted', token=token)

    with pytest.raises(PermissionDeniedError) as caught:
        execute()

    assert caught.value.__context__ is earlier
    assert [step.stdout for step in caught.value.results] == (['current output'] if during_chain else [])
    assert caught.value.__cause__ is None
    assert submitted == expected


class VerifyError(ValueError):
    pass


def test_scope_report_reference_can_outlive_its_registration():
    scope = isolate_module._ScopeReports()
    error = VerifyError('Verification failed.')
    report = isolate_module._ScopeFailure((), _CommandUncertainty(), ())
    first = scope.record(error, report)
    replacement = scope.record(error, report)
    first.owner.__callback__(first.owner)
    assert scope.find(error) is report
    del scope, error
    assert replacement.owner() is None


def test_traceback_report_requires_owner_identity():
    scope = isolate_module._ScopeReports()
    original = VerifyError('The original error owns this report.')
    report = isolate_module._ScopeFailure((), _CommandUncertainty(unconfirmed=True), ())
    with pytest.raises(VerifyError) as caught:
        isolate_module._raise_scope_failure(original, isolate_module._FramedFailure(scope.identity, original, report))
    replacement = ProtocolError('A replacement inherits only the traceback.')
    replacement.__traceback__ = caught.value.__traceback__
    assert isolate_module._find_scope_failure(replacement, replacement.__traceback__, scope) is None
    assert not scope.blocks_retry()


def test_related_cleanup_preserves_following_work():
    callback = _IsolateCleanup()
    latest = _IsolateCleanup()
    current = _IsolateCleanup(previous_cleanup=callback)
    unrelated = _IsolateCleanup()
    work = isolate_module._CallbackWork()
    work.cleanup = callback
    work.latest_cleanup = latest
    assert work.related_cleanup(current) is current
    assert work.related_cleanup(unrelated) is latest


def test_contradictory_completed_status_cannot_exclude_execution(configured, api_stub):
    with configured.scope(state=b'state') as isolate:
        pending = _Pending(api_stub.command_id, SimpleToken())
        pending.terminal_status = _CommandStatus('timed_out', 'timeout', 1.0, None, False, None, False)
        assert isolate._can_exclude_execution(
            ServerUnavailableError('The result became unavailable.'), pending, 'completed', accepted=True,
        ) is False


def test_import_does_not_keep_the_previous_interactive_result_alive():
    script = """
import gc
import sys
import weakref

class PreviousResult:
    pass

result = PreviousResult()
reference = weakref.ref(result)
sys.displayhook(result)
del result
import mutacomp
sys.displayhook(mutacomp)
gc.collect()
assert reference() is None
"""
    process = subprocess.run(
        [sys.executable, '-c', script], cwd=Path(__file__).resolve().parents[2],
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert process.returncode == 0, process.stderr


@pytest.mark.parametrize('open_scope', [False, True])
def test_abandoning_a_deferred_worker_releases_its_retry_guard(open_scope):
    scope = isolate_module._ScopeReports()
    worker = _CommandUncertainty(callback_unconfirmed=None)
    scope.start_worker(worker, during_callback=True)
    deferred = isolate_module._DeferredCommandError('Verification failed.')
    scope.defer_worker(deferred, worker)
    scope_ref = weakref.ref(scope)
    assert scope.blocks_retry()
    if not open_scope:
        del scope
    del deferred
    gc.collect()

    assert worker.callback_unconfirmed is False
    remaining = scope_ref()
    if remaining is not None:
        assert not remaining.blocks_retry()
        assert not remaining._workers


@pytest.mark.parametrize('policy', [ValueError, VerifyError])
def test_copying_a_handled_failure_keeps_its_public_diagnostics(policy, configured, api_stub):
    api_stub.routes['POST', '/v1/commands/results'] = lambda _: result(api_stub, success=False, returncode=1)
    details = {'reason': 'program exited unsuccessfully'}
    failure = policy('Verification failed.')
    vars(failure)['details'] = details
    with configured.scope(state=b'state') as isolate:
        with pytest.raises(policy, match='Verification failed'):
            isolate.run('verify', exception=failure)
        assert json.loads(json.dumps(vars(failure))) == {'details': details}
        saved = copy(failure)

    restored = pickle.loads(pickle.dumps(saved))
    assert type(restored) is type(saved) is policy
    assert json.loads(json.dumps(vars(saved))) == vars(restored) == {'details': details}


@pytest.mark.parametrize('policy', [ValueError, VerifyError])
def test_a_new_error_cannot_inherit_a_report_when_its_address_is_reused(policy, configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}'
    commands = {}
    native_id = id

    def recycled_address(value):
        return 1 if type(value) is policy else native_id(value)

    monkeypatch.setattr(isolate_module, 'id', recycled_address, raising=False)

    def submit(request):
        command_id = str(uuid4())
        commands[command_id] = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': command_id, 'queued_deadline': '2099-01-01T00:00:00Z'})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        command = commands[command_id]
        return result(SimpleNamespace(command_id=command_id), stdout=command, success=command != 'first', returncode=int(command == 'first'))

    api_stub.routes.update({
        ('POST', path + '/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('DELETE', path): lambda _: httpx.Response(403),
    })

    def execute():
        with configured.scope(state=b'state') as isolate:
            with pytest.raises(policy, match='first') as original:
                isolate.run('first', exception=policy)
            saved = copy(original.value)
            del original
            assert isolate.run('current').stdout == 'current'
            gc.collect()
            raise copy(saved)

    with pytest.raises(PermissionDeniedError) as caught:
        execute()

    assert [step.stdout for step in caught.value.results] == ['current']


@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
def test_caller_exception_preserves_serializable_details_after_manager_scope_closes(entrypoint, configured, api_stub):
    api_stub.routes['POST', '/v1/commands/results'] = lambda _: result(api_stub, success=False, returncode=1)
    failure = ValueError('Verification failed.')
    details = {'reason': 'program exited unsuccessfully'}
    vars(failure)['details'] = details

    with pytest.raises(ValueError, match='Verification failed') as caught:
        getattr(configured, entrypoint)('verify', exception=failure, state=b'state')

    assert caught.value is failure
    assert json.loads(json.dumps(vars(caught.value))) == {'details': details}
    assert all(client.is_closed for client in api_stub.clients)


def test_closing_one_user_scope_preserves_the_same_error_record_in_another(configured, api_stub):
    configured.settings.retry_attempts = 1
    outer_id, inner_id = api_stub.isolate_id, str(uuid4())
    failure = ValueError('Verification failed.')
    details = {'reason': 'program exited unsuccessfully'}
    vars(failure)['details'] = details
    commands = {}

    def allocate(_request):
        api_stub.isolate_id = inner_id
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        command = json.loads(request.content)['command']
        identifier = str(uuid4())
        commands[identifier] = command
        return httpx.Response(202, json={'id': identifier, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        command = commands[command_id]
        success = command == 'other diagnostic'
        return result(SimpleNamespace(command_id=command_id), stdout=command, success=success, returncode=int(not success))

    def execute():
        with configured.scope(state=b'state') as outer:
            api_stub.routes.update({
                ('POST', '/v1/isolates'): allocate,
                ('POST', f'/v1/isolates/{outer_id}/commands'): submit,
                ('POST', f'/v1/isolates/{inner_id}/commands'): submit,
                ('POST', '/v1/commands/results'): poll,
                ('DELETE', f'/v1/isolates/{outer_id}'): lambda _: httpx.Response(403),
            })
            with pytest.raises(ValueError, match='Verification failed'):
                outer.run('outer result', exception=failure)
            with pytest.raises(ValueError, match='Verification failed'), configured.scope(state=b'state') as inner:
                inner.run('inner result', exception=failure)
            assert outer.run('other diagnostic').stdout == 'other diagnostic'
            raise failure

    with pytest.raises(PermissionDeniedError) as caught:
        execute()

    assert caught.value.__context__ is failure
    assert [step.stdout for step in caught.value.results] == ['outer result']
    assert json.loads(json.dumps(vars(failure))) == {'details': details}



@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('mode', [
    'independent', 'independent-overlap', 'explicit', 'implicit', 'suppressed', 'handled', 'reused',
    'future-exception', 'cleared',
    pytest.param('group', marks=pytest.mark.skipif(sys.version_info < (3, 11), reason='ExceptionGroup requires Python 3.11.')),
])
def test_scope_retry_guard_depends_on_how_a_background_failure_is_consumed(entrypoint, mode, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    allocations, submissions, active = [], [], []
    operations = {}
    observe = threading.Event()
    get = configured.get

    def remember(state, token):
        runner = get(state, token=token)
        active[:] = [runner]
        if mode == 'independent':
            assert independent is not None
            observe.set()
            independent.result(timeout=2)
        return runner

    def allocate(_request):
        api_stub.isolate_id = next(identifiers)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        operations[command_id] = isolate_id, command
        submissions.append((isolate_id, command))
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        isolate_id, command = operations[command_id]
        row = SimpleNamespace(command_id=command_id)
        if command == 'diagnostic':
            return result(row, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        if isolate_id == first:
            stdout = 'verification failed' if command == 'verify' else command
            return result(row, stdout=stdout, success=False, returncode=1)
        return result(row, stdout='verified')

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'/v1/isolates/{first}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
    })
    monkeypatch.setattr(configured, 'get', remember)

    def independent_task():
        assert observe.wait(2)
        runner = active[0]
        with pytest.raises(ServerUnavailableError):
            runner.run('diagnostic')

    with ThreadPoolExecutor(max_workers=1) as executor:
        independent = executor.submit(independent_task) if mode in ('independent', 'independent-overlap') else None

        class VerifyError(RuntimeError):
            def __init__(self, _message):
                observe.set()
                if independent is not None:
                    independent.result(timeout=2)
                elif mode == 'future-exception':
                    future = executor.submit(active[0].run, 'diagnostic')
                    assert isinstance(future.exception(timeout=2), ServerUnavailableError)
                elif mode == 'reused':
                    shared = ValueError('Diagnostic failed.')

                    class PublishingError(ValueError):
                        def __init__(self, _message):
                            try:
                                active[0].run('diagnostic')
                            except ServerUnavailableError:
                                raise shared from None
                            pytest.fail('The diagnostic outcome must be missing.')

                    first_failure = executor.submit(active[0].run, 'first check', exception=PublishingError)
                    assert first_failure.exception(timeout=2) is shared
                    later_failure = executor.submit(active[0].run, 'later check', exception=shared)
                    assert later_failure.exception(timeout=2) is shared
                    try:
                        first_failure.result(timeout=2)
                    except ValueError as error:
                        raise InfrastructureError('Verification should be retried.') from error
                    pytest.fail('The first check must fail.')
                else:
                    try:
                        executor.submit(active[0].run, 'diagnostic').result(timeout=2)
                    except ServerUnavailableError as error:
                        if mode == 'explicit':
                            raise InfrastructureError('Verification should be retried.') from error
                        if mode == 'implicit':
                            raise InfrastructureError('Verification should be retried.')  # noqa: B904 - Exercise the implicit cause.
                        if mode == 'suppressed':
                            raise InfrastructureError('Verification should be retried.') from None
                        if mode == 'group':
                            group = ExceptionGroup('Concurrent diagnostics failed.', [RuntimeError('Another task failed.'), error])
                            raise InfrastructureError('Verification should be retried.') from group
                        if mode == 'cleared':
                            error.with_traceback(None)
                    else:
                        pytest.fail('The diagnostic command must fail.')
                    gc.collect()
                raise InfrastructureError('Verification should be retried.')

        def verify():
            return getattr(configured, entrypoint)('verify', state=b'state', exception=VerifyError, infrastructure_retries=1)

        if mode != 'independent':
            with pytest.raises(IsolateUnavailableError) as caught:
                verify()
            assert type(caught.value) is IsolateUnavailableError
            assert isinstance(caught.value.__cause__, InfrastructureError)
            assert [step.stdout for step in caught.value.results] == ['verification failed']
            assert allocations == [first]
            commands = ('verify', 'first check', 'diagnostic', 'later check') if mode == 'reused' else ('verify', 'diagnostic')
            assert submissions == [(first, command) for command in commands]
            return
        outcome = verify()
    assert (outcome[0] if entrypoint == 'chain' else outcome).stdout == 'verified'
    assert allocations == [first, replacement]
    assert submissions == [(first, 'diagnostic'), (first, 'verify'), (replacement, 'verify')]



def test_resolved_token_callbacks_do_not_accumulate_in_open_scope(configured, api_stub, monkeypatch):
    poll_token = _Lease._poll_token
    references = []
    with configured.scope(state=b'state') as isolate:
        lease = isolate._lease
        phase = None

        def watch(current):
            with current.lock:
                tracked = phase if current.pending is not None else None
            value = poll_token(current)
            if tracked is not None and tracked[1].is_set():
                tracked[2].set()
            return value

        def check_token():
            if threading.current_thread() is lease.thread:
                entered, release, _ = phase
                entered.set()
                assert release.wait(2)
            return False

        def poll(_):
            if phase is not None:
                assert phase[0].wait(2)
                with lease.lock:
                    references.append(weakref.ref(lease.pending.callback_uncertainty))
            return result(api_stub)

        monkeypatch.setattr(_Lease, '_poll_token', watch)
        api_stub.routes['POST', '/v1/commands/results'] = poll
        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
        for _ in range(8):
            phase = tuple(threading.Event() for _ in range(3))
            try:
                assert isolate.run('verify', token=token).success
            finally:
                phase[1].set()
            assert phase[2].wait(2)
        phase = None
        assert isolate.run('last').success
        gc.collect()
        retained_older_callbacks = sum(reference() is not None for reference in references[:-1])

    gc.collect()
    assert all(reference() is None for reference in references)
    assert retained_older_callbacks == 0


def test_interrupted_callback_entry_keeps_later_background_work_independent(configured, api_stub, monkeypatch):
    configured.settings.retry_attempts = 1
    path = f'/v1/isolates/{api_stub.isolate_id}/commands'
    api_stub.routes.update({
        ('POST', '/v1/commands/results'): lambda _: result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id),
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
    })
    failure = InfrastructureError('A separate operation requests retry.')

    def execute():
        with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
            scope = isolate._scope_reports
            lock = scope._lock

            class InterruptOnEntry:
                armed = True

                def __enter__(self):
                    lock.acquire()

                def __exit__(self, *_args):
                    lock.release()
                    if self.armed and scope._callbacks:
                        self.armed = False
                        raise KeyboardInterrupt

            monkeypatch.setattr(scope, '_lock', InterruptOnEntry())
            token = ConditionToken(lambda: False, caching=False, suppress_exceptions=False)
            with pytest.raises(KeyboardInterrupt):
                isolate.run('interrupted', token=token)
            diagnostic = executor.submit(isolate.run, 'diagnostic')
            assert isinstance(diagnostic.exception(timeout=2), ServerUnavailableError)
            raise failure

    with pytest.raises(InfrastructureError) as caught:
        execute()

    assert caught.value is failure
    assert [json.loads(request.content)['command'] for request in api_stub.requests if request.method == 'POST' and request.url.path == path] == ['diagnostic']


def test_finishing_a_callback_releases_its_marker_without_the_scope_lock(monkeypatch):
    scope = isolate_module._ScopeReports()
    invoked = False

    class InterruptLateAcquisition:
        def __enter__(self):
            if invoked:
                raise KeyboardInterrupt

        def __exit__(self, *_args):
            pass

    def callback():
        nonlocal invoked
        invoked = True
        return 3

    monkeypatch.setattr(scope, '_lock', InterruptLateAcquisition())
    assert scope.invoke_callback(callback, commands=isolate_module._CallbackCommands()) == 3
    assert not scope._callbacks


def test_saved_callback_context_releases_the_handlers_settled_commands():
    scope = isolate_module._ScopeReports()
    commands = isolate_module._CallbackCommands
    with commands(background=True) as active:
        context = copy_context()
        outcome = commands.watch_nested_command(None)
        assert outcome is not None
        outcome.finish(False)
        reference = weakref.ref(outcome.replay_risk)

    assert context.run(commands.watch_nested_command, scope) is None

    del active, outcome
    assert reference() is None
    assert context.run(commands.watch_nested_command, None) is None


@pytest.mark.parametrize('origin', ['foreign', 'background', 'foreground'])
def test_command_distinguishes_local_and_foreign_callback_origins(origin):
    scope = isolate_module._ScopeReports()
    worker = _CommandUncertainty(callback_unconfirmed=None)
    commands = isolate_module._CallbackCommands
    separate_context = copy_context()
    with commands(background=True) as other, ThreadPoolExecutor(max_workers=2) as executor:
        copied = copy_context()

        def run_local():
            with commands(background=origin != 'foreground') as local:
                source = copied if origin == 'foreign' else copy_context()

                def publish():
                    return executor.submit(source.run, commands.watch_nested_command, scope).result(timeout=2)

                outcome = scope.invoke_callback(publish, commands=local, worker=None if origin == 'foreground' else worker)
                assert outcome is not None
                outcome.finish(False, ran=True)
            assert local.unconfirmed is (origin != 'foreground')

        def await_local():
            if origin == 'foreground':
                separate_context.run(run_local)
            else:
                executor.submit(separate_context.run, run_local).result(timeout=2)

        if origin == 'foreign':
            await_local()
        else:
            scope.invoke_callback(await_local, commands=other, worker=worker)

    assert other.unconfirmed is (origin == 'foreign')


def test_local_work_does_not_overwrite_registered_callback_effects(monkeypatch):
    append_effect, registered = threading.Event(), threading.Event()
    owner = threading.current_thread()
    commands = isolate_module._CallbackCommands(background=True)
    getter = _CommandUncertainty.__getattribute__

    def read_before_registration(uncertainty, field):
        value = getter(uncertainty, field)
        if uncertainty is commands.uncertainty and field == 'callbacks' and threading.current_thread() is owner and not append_effect.is_set():
            append_effect.set()
            assert registered.wait(2)
        return value

    def publish():
        assert append_effect.wait(2)
        outcome = isolate_module._CallbackCommands.watch_nested_command(None)
        assert outcome is not None
        outcome.finish(False, ran=True)
        registered.set()

    with ThreadPoolExecutor(max_workers=1) as executor, commands:
        remote = executor.submit(copy_context().run, publish)
        monkeypatch.setattr(_CommandUncertainty, '__getattribute__', read_before_registration)
        commands.uncertainty.include(_CommandUncertainty())
        remote.result(timeout=2)

    assert commands.unconfirmed


@pytest.mark.parametrize('stage', ['reference', 'thread-local'])
def test_interrupted_callback_entry_restores_previous_context(stage, monkeypatch):
    commands = isolate_module._CallbackCommands
    original_ref = weakref.ref
    outer = commands()
    interrupted = commands()

    class InterruptPublishingThreadLocal:
        def __setattr__(self, name, value):
            super().__setattr__(name, value)
            if value is interrupted:
                raise KeyboardInterrupt

    def interrupt_reference(value):
        if value is interrupted:
            raise KeyboardInterrupt
        return original_ref(value)

    if stage == 'reference':
        monkeypatch.setattr(isolate_module, 'ref', interrupt_reference)
    else:
        monkeypatch.setattr(commands, '_local', InterruptPublishingThreadLocal())
    with outer:
        origins = commands._origins.get()
        with pytest.raises(KeyboardInterrupt), interrupted:
            pytest.fail('The callback context should not open.')
        assert commands.current() is outer
        assert commands._origins.get() == origins


def test_callback_exit_waits_until_the_command_is_registered(monkeypatch):
    entered, resume = threading.Event(), threading.Event()
    owner = threading.current_thread()
    commands = isolate_module._CallbackCommands(background=True)
    original_lock = commands._effect_lock
    include = _CommandUncertainty.include_pending

    class RegistrationLock:
        def __enter__(self):
            if threading.current_thread() is owner:
                resume.set()
            return original_lock.__enter__()

        def __exit__(self, *error):
            return original_lock.__exit__(*error)

    def pause_registration(uncertainty, tracked):
        if uncertainty is commands._effects:
            entered.set()
            assert resume.wait(2)
        include(uncertainty, tracked)

    monkeypatch.setattr(commands, '_effect_lock', RegistrationLock())
    monkeypatch.setattr(_CommandUncertainty, 'include_pending', pause_registration)
    with ThreadPoolExecutor(max_workers=1) as executor:
        try:
            with commands:
                registered = executor.submit(copy_context().run, isolate_module._CallbackCommands.watch_nested_command, None)
                assert entered.wait(2)
            assert commands.unconfirmed
        finally:
            resume.set()
        assert registered.result(timeout=2) is not None


def test_successful_background_metadata_does_not_accumulate_in_one_running_callback(configured, api_stub, monkeypatch):
    api_stub.routes['POST', '/v1/commands/results'] = lambda _: result(api_stub, success=False, returncode=1)
    workers = []
    start = isolate_module._ScopeReports.start_worker

    def observe(scope, worker, during_callback):
        workers.append(weakref.ref(worker))
        start(scope, worker, during_callback)

    monkeypatch.setattr(isolate_module._ScopeReports, 'start_worker', observe)
    with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        class VerifyError(RuntimeError):
            def __init__(self, message):
                for _ in range(8):
                    assert executor.submit(isolate.get_benchmarks).result(timeout=2).single_core is None
                gc.collect()
                assert all(reference() is None for reference in workers[:-1])
                super().__init__(message)

        with pytest.raises(VerifyError):
            isolate.run('verify', exception=VerifyError)

    gc.collect()
    assert len(workers) == 8
    assert all(reference() is None for reference in workers)


@pytest.mark.parametrize('publish', [False, True])
def test_direct_isolate_policy_checks_for_unknown_callback_work(publish, configured, api_stub):
    configured.settings.retry_attempts = 1
    submitted = []

    def submit(request):
        submitted.append(json.loads(request.content)['command'])
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    def poll(_request):
        if submitted[-1] == 'publish':
            return result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(api_stub, stdout='verification failed', success=False, returncode=1)

    path = f'/v1/isolates/{api_stub.isolate_id}'
    api_stub.routes.update({
        ('POST', f'{path}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
    })
    with ExitStack() as lease:
        isolate = configured.get(b'state')
        lease.callback(isolate.kill)

        class VerifyError(RuntimeError):
            def __init__(self, _message):
                if publish:
                    with pytest.raises(ServerUnavailableError):
                        isolate.run('publish')
                raise InfrastructureError('Verification requires retry.')

        expected = IsolateUnavailableError if publish else InfrastructureError
        with pytest.raises(expected) as caught:
            isolate.run('verify', exception=VerifyError)

    assert type(caught.value) is expected
    assert submitted == (['verify', 'publish'] if publish else ['verify'])
    if publish:
        assert [step.stdout for step in caught.value.results] == ['verification failed']



@pytest.mark.parametrize('policy', [ValueError, VerifyError])
def test_cancelled_chain_can_apply_a_policy_from_another_thread_after_close(policy, configured, api_stub):
    with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        isolate.kill()
        cancelled = executor.submit(isolate.chain, 'never submitted', token=SimpleToken(cancelled=True), exception=policy)
        assert type(cancelled.exception(timeout=2)) is policy

    assert all('/commands' not in request.url.path for request in api_stub.requests)


@pytest.mark.parametrize('mode', ['result', 'exception', 'cleared', 'after-callback'])
def test_chain_does_not_repeat_awaited_publication_after_confirmed_lease_loss(mode, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    first, replacement = api_stub.isolate_id, str(uuid4())
    ids = iter((first, replacement))
    allocations, submissions, reported = [], [], set()
    commands = {}
    get = configured.get
    release = threading.Event()
    publishing = threading.Event()
    runner = None
    lease_lost = False

    def remember(state, token):
        nonlocal runner
        runner = get(state, token=token)
        return runner

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        nonlocal lease_lost
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        submissions.append((isolate_id, command))
        if (isolate_id, command) == (first, 'verify'):
            lease_lost = True
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        command_id = str(uuid4())
        commands[command_id] = isolate_id, command
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        isolate_id, command = commands[command_id]
        row = SimpleNamespace(command_id=command_id)
        if (isolate_id, command) == (first, 'publish report'):
            return result(row, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(row, stdout=command)

    def inspect_first(_request):
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(
            api_stub, 'failed' if lease_lost else 'ready', error='agent_lease_expired' if lease_lost else None,
        ))

    def output(_request):
        publishing.set()
        if mode == 'after-callback':
            assert release.wait(2)
        return httpx.Response(503)

    invoke_callback = isolate_module._ScopeReports.invoke_callback

    def invoke_and_release(scope, callback, **kwargs):
        try:
            return invoke_callback(scope, callback, **kwargs)
        finally:
            if publishing.is_set():
                release.set()

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'/v1/isolates/{first}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('GET', f'/v1/isolates/{first}'): inspect_first,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): output,
    })
    monkeypatch.setattr(configured, 'get', remember)
    monkeypatch.setattr(isolate_module._ScopeReports, 'invoke_callback', invoke_and_release)

    owner = threading.current_thread()
    with ThreadPoolExecutor(max_workers=1) as executor:
        def check():
            if runner is not None and threading.current_thread() is owner:
                identifier = runner.get_id()
                if identifier not in reported:
                    reported.add(identifier)
                    publication = executor.submit(runner.run, 'publish report')
                    if mode == 'exception':
                        assert isinstance(publication.exception(timeout=2), ServerUnavailableError)
                    elif mode == 'after-callback':
                        assert publishing.wait(2)
                    else:
                        with pytest.raises(ServerUnavailableError) as failed:
                            publication.result(timeout=2)
                        if mode == 'cleared':
                            failed.value.with_traceback(None)
            return False

        token = ConditionToken(check, caching=False, suppress_exceptions=False)
        with pytest.raises(IsolateUnavailableError) as caught:
            configured.chain('verify', token=token, infrastructure_retries=1, state=b'state')

    assert allocations == [first], (allocations, submissions)
    assert submissions == [(first, 'publish report'), (first, 'verify')]
    assert type(caught.value) is IsolateUnavailableError
    assert isinstance(caught.value.__cause__, InfrastructureError)



def test_independent_worker_failures_are_released_while_policy_runs(configured, api_stub):
    configured.settings.retry_attempts = 1
    operations = {}
    references = []
    retained = []

    def submit(request):
        identifier = str(uuid4())
        operations[identifier] = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': identifier, 'queued_deadline': '2099-01-01T00:00:00Z'})

    def poll(request):
        identifier, = json.loads(request.content)['ids']
        row = SimpleNamespace(command_id=identifier)
        command = operations[identifier]
        if command == 'diagnostic':
            return result(row, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        return result(row, success=command != 'verify', returncode=int(command == 'verify'))

    api_stub.routes.update({
        ('POST', f'/v1/isolates/{api_stub.isolate_id}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
    })

    with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
        def diagnostic():
            scratch = DiagnosticScratch()
            try:
                isolate.run('diagnostic')
            except ServerUnavailableError:
                return weakref.ref(scratch)
            pytest.fail('The diagnostic result must be unavailable.')

        class VerifyError(RuntimeError):
            def __init__(self, message):
                for _ in range(8):
                    references.append(executor.submit(diagnostic).result(timeout=2))
                assert executor.submit(isolate.run, 'audit').result(timeout=2).success
                gc.collect()
                retained.append(sum(reference() is not None for reference in references))
                super().__init__(message)

        with pytest.raises(VerifyError):
            isolate.run('verify', exception=VerifyError)

    gc.collect()
    assert all(reference() is None for reference in references)
    assert retained == [0]



@pytest.mark.parametrize('start', ['before-callback', 'during-callback'])
def test_worker_accepted_before_callback_exits_cannot_replay_during_scope_cleanup(start, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    first, next_ = api_stub.isolate_id, str(uuid4())
    lots = iter((first, next_))
    targets = first, next_
    publishing = {target: threading.Event() for target in targets}
    deleting = {target: threading.Event() for target in targets}
    started = {target: threading.Event() for target in targets}
    operations = {}
    allocations, submissions, futures = [], [], []
    get = configured.get
    runner = None
    owner = threading.current_thread()
    callback_active = isolate_module._ScopeReports.callback_active

    def remember(state, token):
        nonlocal runner
        runner = get(state, token=token)
        return runner

    def allocate(_):
        api_stub.isolate_id = next(lots)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        identifier = str(uuid4())
        operations[identifier] = target, command
        submissions.append((target, command))
        return httpx.Response(202, json={'id': identifier, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        identifier, = json.loads(request.content)['ids']
        target, command = operations[identifier]
        row = SimpleNamespace(command_id=identifier)
        if command == 'publish':
            return result(row, stdout=None, stdout_artifact_id=target)
        if start == 'before-callback':
            futures.append(executor.submit(runner.run, 'publish'))
            assert started[target].wait(2)
        return result(row, success=False, returncode=1)

    def stdout(request):
        target = request.url.path.split('/')[-2]
        publishing[target].set()
        assert deleting[target].wait(2)
        return httpx.Response(503)

    def delete(request):
        target = request.url.path.split('/')[-1]
        deleting[target].set()
        return httpx.Response(202)

    def signal_worker(scope):
        active = callback_active(scope)
        if not active and threading.current_thread() is not owner:
            started[runner.get_id().split(':')[-1]].set()
        return active

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', '/v1/commands/results'): poll,
        **{('POST', f'/v1/isolates/{target}/commands'): submit for target in targets},
        **{('GET', f'/v1/artifacts/{target}/content'): stdout for target in targets},
        **{('DELETE', f'/v1/isolates/{target}'): delete for target in targets},
    })
    monkeypatch.setattr(configured, 'get', remember)
    monkeypatch.setattr(isolate_module._ScopeReports, 'callback_active', signal_worker)

    with ThreadPoolExecutor(max_workers=1) as executor:
        class VerifyError(RuntimeError):
            def __init__(self, _):
                target = runner.get_id().split(':')[-1]
                if start == 'during-callback':
                    futures.append(executor.submit(runner.run, 'publish'))
                assert publishing[target].wait(2)
                raise InfrastructureError('Verification requires retry.')

        failure = None
        try:
            configured.run('verify', state=b'state', exception=VerifyError, infrastructure_retries=1)
        except (InfrastructureError, IsolateUnavailableError) as error:
            failure = error
        finally:
            for event in deleting.values():
                event.set()
        assert all(isinstance(future.exception(timeout=2), ServerUnavailableError) for future in futures)

    assert allocations == [first], submissions
    assert submissions == [(first, 'verify'), (first, 'publish')]
    assert type(failure) is IsolateUnavailableError



@pytest.mark.parametrize('when', ['before', 'inside'])
def test_queued_work_belongs_to_the_callback_only_when_it_started_inside(when, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    first, replacement = api_stub.isolate_id, str(uuid4())
    identifiers = iter((first, replacement))
    allocations, submissions, active = [], [], []
    commands = {}
    audit_start = threading.Event()
    audit_waiting = threading.Event()
    callback_done = threading.Event()
    audit_done = threading.Event()
    audit_thread = threading.current_thread()
    get = configured.get
    invoke_callback = isolate_module._ScopeReports.invoke_callback
    apply_policy = isolate_module.MutacompIsolate._raise_command_policy

    class ObserveAcquisition:
        def __init__(self, lock):
            self.lock = lock

        def acquire(self):
            if threading.current_thread() is audit_thread:
                audit_waiting.set()
            return self.lock.acquire()

        def release(self):
            return self.lock.release()

        def __enter__(self):
            self.acquire()
            return self

        def __exit__(self, *_):
            self.release()

    def get_active(state, token):
        isolate = get(state, token=token)
        if api_stub.isolate_id == first:
            isolate._operations = ObserveAcquisition(isolate._operations)
        active[:] = [isolate]
        return isolate

    def start_audit():
        if when == 'before' and active and api_stub.isolate_id == first and not audit_start.is_set():
            audit_start.set()
            assert audit_waiting.wait(3)

    def before_callback(scope, callback, **kwargs):
        start_audit()
        return invoke_callback(scope, callback, **kwargs)

    def after_releasing_main_work(isolate, *args):
        if isolate.get_id().endswith(first):
            assert audit_done.wait(3)
        return apply_policy(isolate, *args)

    def allocate(_):
        api_stub.isolate_id = next(identifiers)
        allocations.append(api_stub.isolate_id)
        return httpx.Response(202, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        if command == 'one audit':
            assert callback_done.is_set()
        submissions.append((target, command))
        commands[command_id] = target, command
        return httpx.Response(202, json={'id': command_id, 'isolate_id': target, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        target, command = commands[command_id]
        row = SimpleNamespace(command_id=command_id)
        if command == 'one audit':
            return result(row, stdout=None, stdout_artifact_id=api_stub.artifact_id)
        if target == first:
            return result(row, stdout='initial policy failure', success=False, returncode=1)
        return result(row, stdout='retry succeeded')

    def check():
        if active and api_stub.isolate_id == first:
            if when == 'inside' and not audit_start.is_set():
                audit_start.set()
                assert audit_waiting.wait(3)
            if audit_waiting.is_set():
                callback_done.set()
        return False

    monkeypatch.setattr(configured, 'get', get_active)
    monkeypatch.setattr(isolate_module._ScopeReports, 'invoke_callback', before_callback)
    monkeypatch.setattr(isolate_module.MutacompIsolate, '_raise_command_policy', after_releasing_main_work)
    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', f'/v1/isolates/{first}/commands'): submit,
        ('POST', f'/v1/isolates/{replacement}/commands'): submit,
        ('POST', '/v1/commands/results'): poll,
        ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
    })
    policy = InfrastructureError('Retry only this verification.')
    token = ConditionToken(check, caching=False, suppress_exceptions=False)
    with ThreadPoolExecutor(max_workers=1) as executor:
        verification = executor.submit(configured.run, 'verify', token=token, exception=policy, state=b'state', infrastructure_retries=1)
        try:
            assert audit_start.wait(3)
            with pytest.raises(ServerUnavailableError):
                active[0].run('one audit')
        finally:
            audit_done.set()
        if when == 'inside':
            with pytest.raises(IsolateUnavailableError):
                verification.result(timeout=3)
            assert allocations == [first]
            assert submissions == [(first, 'verify'), (first, 'one audit')]
            return
        outcome = verification.result(timeout=3)

    assert outcome.stdout == 'retry succeeded'
    assert allocations == [first, replacement]
    assert submissions == [(first, 'verify'), (first, 'one audit'), (replacement, 'verify')]



def test_owned_worker_callback_cannot_repeat_its_followup_during_close(configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    targets = api_stub.isolate_id, str(uuid4())
    available = iter(targets)
    entered, handoff, publishing, deleting = ({target: threading.Event() for target in targets} for _ in range(4))
    operations, submissions, futures = {}, [], []
    runner = None
    get = configured.get
    close_scope = manager_module._MutacompScope.__exit__

    def remember(state, token):
        nonlocal runner
        runner = get(state, token=token)
        return runner

    def allocate(_):
        api_stub.isolate_id = next(available)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        target = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        identifier = str(uuid4())
        operations[identifier] = target, command
        submissions.append((target, command))
        return httpx.Response(202, json={'id': identifier, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        identifier, = json.loads(request.content)['ids']
        target, command = operations[identifier]
        row = SimpleNamespace(command_id=identifier)
        if command == 'publish':
            return result(row, stdout=None, stdout_artifact_id=target)
        return result(row, success=False, returncode=1)

    def stdout(request):
        target = request.url.path.split('/')[-2]
        publishing[target].set()
        assert deleting[target].wait(3)
        return httpx.Response(503)

    def delete(request):
        target = request.url.path.split('/')[-1]
        deleting[target].set()
        return httpx.Response(202)

    def handoff_on_close(scope, error_type, error, trace):
        if isinstance(error, InfrastructureError):
            target = scope.isolate.get_id().split(':')[-1]
            handoff[target].set()
            assert publishing[target].wait(3)
        return close_scope(scope, error_type, error, trace)

    api_stub.routes.update({
        ('POST', '/v1/isolates'): allocate,
        ('POST', '/v1/commands/results'): poll,
        **{('POST', f'/v1/isolates/{target}/commands'): submit for target in targets},
        **{('GET', f'/v1/artifacts/{target}/content'): stdout for target in targets},
        **{('DELETE', f'/v1/isolates/{target}'): delete for target in targets},
    })
    monkeypatch.setattr(configured, 'get', remember)
    monkeypatch.setattr(manager_module._MutacompScope, '__exit__', handoff_on_close)

    with ThreadPoolExecutor(max_workers=1) as executor:
        class VerifyError(RuntimeError):
            def __init__(self, _):
                current = runner
                target = current.get_id().split(':')[-1]

                class PreparePublicationError(RuntimeError):
                    def __init__(self, _):
                        entered[target].set()
                        assert handoff[target].wait(3)
                        current.run('publish')

                futures.append(executor.submit(current.run, 'prepare publish', exception=PreparePublicationError))
                assert entered[target].wait(3)
                raise InfrastructureError('Verification requires retry.')

        failure = None
        try:
            configured.run('verify', state=b'state', exception=VerifyError, infrastructure_retries=1)
        except (InfrastructureError, IsolateUnavailableError) as error:
            failure = error
        finally:
            for event in deleting.values():
                event.set()
        assert all(isinstance(future.exception(timeout=3), ServerUnavailableError) for future in futures)

    assert submissions == [(targets[0], command) for command in ('verify', 'prepare publish', 'publish')]
    assert type(failure) is IsolateUnavailableError



@pytest.mark.parametrize('entrypoint', ['run', 'chain'])
@pytest.mark.parametrize('mode', ['clean', 'settled', 'active', 'started-before', 'handoff', 'builtin-handoff', 'token', 'token-settled'])
def test_active_worker_callback_cannot_replay_foreign_output(entrypoint, mode, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    configured.settings.renew_interval = 60
    reporter_id, first, replacement = api_stub.isolate_id, str(uuid4()), str(uuid4())
    ids = iter((first, replacement))
    publishing = {target: threading.Event() for target in (first, replacement)}
    waiting_for_policy = {target: threading.Event() for target in publishing}
    release = threading.Event()
    allocations, requests, active, futures = [], [], [], []
    operations = {}
    get = configured.get
    can_retry = mode in ('clean', 'builtin-handoff')
    token_callback = mode in ('token', 'token-settled')
    owner = threading.current_thread()

    def remember(state, token):
        isolate = get(state, token=token)
        active[:] = [isolate]
        return isolate

    def allocate(_request):
        api_stub.isolate_id = next(ids)
        allocations.append(api_stub.isolate_id)
        if api_stub.isolate_id == replacement:
            release.set()
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        command_id = str(uuid4())
        operations[command_id] = isolate_id, command, api_stub.isolate_id
        requests.append((isolate_id, command))
        return httpx.Response(202, json={
            'id': command_id, 'isolate_id': isolate_id, 'queued_deadline': LIVE_EXPIRY,
        })

    def poll(request):
        command_id, = json.loads(request.content)['ids']
        _, command, attempt = operations[command_id]
        row = SimpleNamespace(command_id=command_id)
        if command == 'publish':
            if mode in ('settled', 'token-settled'):
                return result(row, stdout='published')
            return result(row, stdout=None, stdout_artifact_id=attempt)
        if attempt == replacement and can_retry:
            return result(row, stdout='verified')
        if command == 'verify' and mode == 'started-before':
            futures.append(executor.submit(active[0].run, 'probe', exception=ReportError))
        return result(row, success=False, returncode=1)

    def log(request):
        attempt = request.url.path.split('/')[-2]
        publishing[attempt].set()
        assert release.wait(2)
        return httpx.Response(503)

    with configured.scope(state=b'state') as reporter:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            **{('POST', f'/v1/isolates/{target}/commands'): submit for target in (reporter_id, first, replacement)},
            ('POST', '/v1/commands/results'): poll,
            ('GET', f'/v1/isolates/{reporter_id}'): lambda _: httpx.Response(200, headers={'Date': SERVER_DATE}, json={
                **isolate_payload(api_stub), 'id': reporter_id,
            }),
            **{('GET', f'/v1/artifacts/{target}/content'): log for target in (first, replacement)},
        })
        monkeypatch.setattr(configured, 'get', remember)

        class ReportError(RuntimeError):
            def __init__(self, message):
                if mode == 'settled':
                    assert reporter.run('publish').stdout == 'published'
                elif mode != 'clean':
                    with pytest.raises(ServerUnavailableError):
                        reporter.run('publish')
                super().__init__(message)

        worker_policy = ValueError if mode == 'builtin-handoff' else ReportError
        invoke_callback = isolate_module._ScopeReports.invoke_callback
        apply_policy = MutacompIsolate._raise_command_policy

        def wait_for_worker(scope, callback, **kwargs):
            if mode == 'started-before' and threading.current_thread() is owner:
                assert publishing[api_stub.isolate_id].wait(2)
            return invoke_callback(scope, callback, **kwargs)

        def hold_policy(isolate, policy, deferred):
            if mode in ('handoff', 'builtin-handoff') and policy is worker_policy:
                target = isolate.get_id().split(':')[-1]
                waiting_for_policy[target].set()
                assert release.wait(2)
            return apply_policy(isolate, policy, deferred)

        monkeypatch.setattr(isolate_module._ScopeReports, 'invoke_callback', wait_for_worker)
        monkeypatch.setattr(MutacompIsolate, '_raise_command_policy', hold_policy)

        with ThreadPoolExecutor(max_workers=1) as executor:
            class VerifyError(RuntimeError):
                def __init__(self, _message):
                    attempt = api_stub.isolate_id
                    if token_callback:
                        def check():
                            if mode == 'token-settled':
                                assert reporter.run('publish').stdout == 'published'
                            else:
                                with pytest.raises(ServerUnavailableError):
                                    reporter.run('publish')
                            return True

                        token = ConditionToken(check, caching=False, suppress_exceptions=False)
                        futures.append(executor.submit(active[0].chain, 'never submitted', token=token))
                    elif mode != 'started-before':
                        futures.append(executor.submit(active[0].run, 'probe', exception=worker_policy))
                    if mode == 'token-settled':
                        futures[-1].result(timeout=2)
                    elif mode in ('clean', 'settled'):
                        assert isinstance(futures[-1].exception(timeout=2), ReportError)
                    else:
                        ready = waiting_for_policy if mode in ('handoff', 'builtin-handoff') else publishing
                        assert ready[attempt].wait(2)
                    raise InfrastructureError('The verification must be retried.')

            failure = None
            try:
                output = getattr(configured, entrypoint)('verify', state=b'state', exception=VerifyError, infrastructure_retries=1)
            except (InfrastructureError, IsolateUnavailableError) as error:
                failure = error
            finally:
                release.set()
            for future in futures:
                if token_callback:
                    future.result(timeout=2)
                else:
                    assert isinstance(future.exception(timeout=2), worker_policy)

    expected = [(first, 'verify')]
    if not token_callback:
        expected.append((first, 'probe'))
    if mode not in ('clean', 'builtin-handoff'):
        expected.append((reporter_id, 'publish'))
    if can_retry:
        assert failure is None
        assert (output[0] if entrypoint == 'chain' else output).stdout == 'verified'
        assert allocations == [first, replacement]
        assert requests == [*expected, (replacement, 'verify')]
        return
    assert requests == expected
    assert allocations == [first]
    assert type(failure) is IsolateUnavailableError
    assert str(failure) == 'Retrying the attempt could run a command twice.'



@pytest.mark.parametrize(('target', 'outcome'), [
    ('foreign', 'completed'), ('future', 'completed'), ('foreign', 'queued'), ('future', 'queued'),
    ('foreign', 'dispatched'), ('foreign', 'missing'), ('foreign', 'conflicting'), ('future', 'rejected'),
    ('foreign', 'queued-ack'), ('future', 'queued-ack'), ('future', 'dispatched-ack'), ('future', 'partial-ack'),
    ('future', 'encoding-error'), ('foreign', 'running-before-timeout'), ('foreign', 'running-ack'),
    ('foreign', 'queued-ack-unavailable'), ('future', 'queued-ack-unavailable'), ('future', 'dispatched-ack-unavailable'),
    ('foreign', 'contradictory-result'), ('future', 'interrupted-rejection'),
    ('foreign', 'queued-status-unavailable'), ('future', 'queued-status-unavailable'), ('future', 'details-unavailable'),
    ('foreign', 'lost-queue-status-unavailable'), ('foreign', 'lost-dispatched-status-unavailable'),
    ('future', 'queued-ack-interrupted-clear'), ('foreign', 'queued-ack-log-unavailable'),
    ('foreign', 'cancelled-while-queued-unavailable'), ('foreign', 'cancelled-detail-unavailable'),
    ('foreign', 'completed-during-cancel'),
    ('future', 'interrupted-before-send'), ('future', 'interrupted-422'), ('future', 'interrupted-503'),
])
def test_retry_checks_whether_a_background_publication_ran(target, outcome, configured, api_stub, monkeypatch):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    reporter, first, replacement = api_stub.isolate_id, str(uuid4()), str(uuid4())
    identifiers = iter((first, replacement))
    operations, submissions, committed, registered = {}, [], [], set()
    observed_running = set()
    interrupt_on_clear = threading.Event()
    interrupt_on_failure = threading.Event()
    publication_token = SimpleToken()
    cancel_received = threading.Event()
    set_pending = _Lease.set_pending
    fail = _Lease.fail
    runner = None
    initial_lost = False
    reporter_lost = outcome.startswith('lost-')
    queued_status = (
        'queued-status-unavailable', 'details-unavailable', 'lost-queue-status-unavailable', 'lost-dispatched-status-unavailable',
        'cancelled-while-queued-unavailable', 'cancelled-detail-unavailable',
    )
    terminal_ack = (
        'queued-ack', 'dispatched-ack', 'queued-ack-unavailable', 'dispatched-ack-unavailable',
        'queued-ack-interrupted-clear', 'queued-ack-log-unavailable', 'contradictory-result',
    )
    get = configured.get

    def remember(state, token):
        nonlocal runner
        runner = get(state, token=token)
        return runner

    def allocate(_):
        api_stub.isolate_id = next(identifiers)
        return httpx.Response(202, headers={'Date': SERVER_DATE}, json=isolate_payload(api_stub))

    def submit(request):
        nonlocal initial_lost
        isolate_id = request.url.path.split('/')[-2]
        command = json.loads(request.content)['command']
        submissions.append((isolate_id, command))
        if (isolate_id, command) == (first, 'verify'):
            initial_lost = True
            return httpx.Response(409, json={'detail': 'Isolate is not ready'})
        if (isolate_id, command) == (first, 'commit report') and outcome in ('rejected', 'interrupted-rejection'):
            if outcome == 'interrupted-rejection':
                interrupt_on_clear.set()
            return httpx.Response(409, json={'detail': 'Pending command quota exceeded'})
        if (isolate_id, command) == (first, 'commit report') and outcome in ('interrupted-422', 'interrupted-503'):
            return httpx.Response(422 if outcome == 'interrupted-422' else 503)
        if (isolate_id, command) == (first, 'commit report') and outcome == 'interrupted-before-send':
            raise httpx.ConnectTimeout('The command was not sent.', request=request)
        identifier = str(uuid4())
        operations[identifier] = isolate_id, command, api_stub.isolate_id
        accepted = {'id': identifier, 'queued_deadline': LIVE_EXPIRY}
        if command == 'commit report' and api_stub.isolate_id == first and outcome not in ('completed', 'missing'):
            detail = {
                **accepted, 'isolate_id': isolate_id, 'status': 'running' if outcome == 'conflicting' else 'timed_out',
                'dispatched_at': '2026-12-08T12:00:20Z' if outcome == 'dispatched' else None,
                'started_at': None, 'cancel_requested_at': None,
            }
            if outcome in ('cancelled-while-queued-unavailable', 'cancelled-detail-unavailable'):
                detail.update(cancel_reason='timeout', cancel_requested_at='2026-12-08T12:00:20Z', timeout_seconds=10)
            if outcome not in ('queued-ack', 'queued-ack-unavailable', 'contradictory-result'):
                api_stub.routes['GET', f'/v1/commands/{identifier}'] = lambda _: (
                    httpx.Response(503) if outcome == 'details-unavailable' else httpx.Response(200, json=detail)
                )
            if outcome in terminal_ack:
                accepted = {**detail, 'dispatched_at': '2026-12-08T12:00:20Z' if outcome.startswith('dispatched-ack') else None}
                if outcome == 'queued-ack-interrupted-clear':
                    interrupt_on_clear.set()
            elif outcome == 'partial-ack':
                accepted.update(isolate_id=isolate_id, status='timed_out')
            elif outcome == 'running-ack':
                accepted.update(isolate_id=isolate_id, status='running')
            elif outcome in queued_status or outcome == 'completed-during-cancel':
                accepted.update(isolate_id=isolate_id, status='queued')
        return httpx.Response(202, json=accepted)

    def poll(request):
        identifier, = json.loads(request.content)['ids']
        isolate_id, command, attempt = operations[identifier]
        row = SimpleNamespace(command_id=identifier)
        if command == 'commit report':
            if attempt == first and outcome != 'completed':
                completed = outcome == 'completed-during-cancel'
                if completed:
                    pending = publisher._lease.pending
                    assert pending is not None
                    publication_token.cancel()
                    assert cancel_received.wait(2)
                    assert pending.cancel_done.wait(2)
                    committed.append(isolate_id)
                if outcome == 'running-before-timeout' and identifier not in observed_running:
                    observed_running.add(identifier)
                    return httpx.Response(200, json=[{'id': identifier, 'status': 'running', 'result': None}])
                if outcome.endswith('-unavailable') and outcome != 'queued-ack-log-unavailable':
                    return httpx.Response(503)
                if outcome == 'contradictory-result':
                    return result(row, stdout='The result contradicts the receipt.')
                artifact = api_stub.artifact_id if completed or outcome == 'queued-ack-log-unavailable' else None
                return result(
                    row, 'completed' if completed else 'timed_out', success=completed, returncode=0 if completed else None,
                    stdout=None, stdout_artifact_id=artifact,
                )
            committed.append(isolate_id)
        if command == 'collect diagnostics':
            return result(row, success=False, returncode=1)
        return result(row, stdout=command)

    def statuses(request):
        identifier, = json.loads(request.content)['ids']
        isolate_id, _, _ = operations[identifier]
        return httpx.Response(200, json=[{
            'id': identifier, 'isolate_id': isolate_id, 'status': 'timed_out',
            'started_at': '2026-12-08T12:00:20Z' if outcome == 'lost-dispatched-status-unavailable' else None,
            'cancel_reason': 'user' if outcome == 'cancelled-while-queued-unavailable' else None,
        }])

    def cancel(request):
        identifier, = json.loads(request.content)['ids']
        cancel_received.set()
        return httpx.Response(202, json=[{'id': identifier, 'isolate_id': reporter, 'status': 'timed_out'}])

    def inspect_first(_):
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(
            SimpleNamespace(isolate_id=first, computer_id=api_stub.computer_id),
            'failed' if initial_lost else 'ready', error='agent_lease_expired' if initial_lost else None,
        ))

    def inspect_reporter(_):
        return httpx.Response(200, headers={'Date': SERVER_DATE}, json=isolate_payload(
            SimpleNamespace(isolate_id=reporter, computer_id=api_stub.computer_id),
            'failed' if reporter_lost else 'ready', error='agent_lease_expired' if reporter_lost else None,
        ))

    def clear_pending(lease, pending):
        if lease.isolate_id == first and pending is None and interrupt_on_clear.is_set():
            interrupt_on_clear.clear()
            raise KeyboardInterrupt
        set_pending(lease, pending)

    def record_failure(lease, error, **kwargs):
        if lease.isolate_id == first and interrupt_on_failure.is_set():
            interrupt_on_failure.clear()
            raise KeyboardInterrupt
        fail(lease, error, **kwargs)

    with configured.scope(state=b'state') as publisher, ThreadPoolExecutor(max_workers=2) as executor:
        api_stub.routes.update({
            ('POST', '/v1/isolates'): allocate,
            ('POST', '/v1/commands/results'): poll,
            ('POST', '/v1/commands/statuses'): statuses,
            ('POST', '/v1/commands/cancel'): cancel,
            ('GET', f'/v1/isolates/{first}'): inspect_first,
            ('GET', f'/v1/isolates/{reporter}'): inspect_reporter,
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
            **{('POST', f'/v1/isolates/{target}/commands'): submit for target in (reporter, first, replacement)},
        })
        monkeypatch.setattr(configured, 'get', remember)
        monkeypatch.setattr(_Lease, 'set_pending', clear_pending)
        monkeypatch.setattr(_Lease, 'fail', record_failure)
        owner = threading.current_thread()

        class DiagnosticReportError(RuntimeError):
            def __init__(self, message):
                def publish():
                    command = '\ud800' if api_stub.isolate_id == first and outcome == 'encoding-error' else 'commit report'
                    if target == 'future':
                        return executor.submit(runner.run, command).result(timeout=2)
                    if outcome == 'completed-during-cancel' and api_stub.isolate_id == first:
                        return publisher.run(command, token=publication_token)
                    return publisher.run(command)

                if reporter_lost:
                    if api_stub.isolate_id == first:
                        with pytest.raises(IsolateUnavailableError) as lost_publication:
                            publish()
                        assert isinstance(lost_publication.value.__cause__, IsolateLostError)
                elif outcome == 'rejected' and not initial_lost:
                    with pytest.raises(APIError, match='409'):
                        publish()
                elif outcome in ('interrupted-rejection', 'queued-ack-interrupted-clear') and api_stub.isolate_id == first:
                    with pytest.raises(KeyboardInterrupt):
                        publish()
                elif outcome in ('interrupted-before-send', 'interrupted-422', 'interrupted-503') and api_stub.isolate_id == first:
                    interrupt_on_failure.set()
                    with pytest.raises(KeyboardInterrupt):
                        publish()
                elif outcome == 'encoding-error' and api_stub.isolate_id == first:
                    with pytest.raises(UnicodeEncodeError):
                        publish()
                elif api_stub.isolate_id == first and (
                    outcome.endswith('-unavailable') or outcome in ('contradictory-result', 'completed-during-cancel')
                ):
                    with pytest.raises(ProtocolError if outcome == 'contradictory-result' else ServerUnavailableError):
                        publish()
                else:
                    assert publish().status in ('completed', 'timed_out')
                super().__init__(message)

        def check():
            if runner is not None and threading.current_thread() is owner:
                identifier = runner.get_id()
                if identifier not in registered:
                    registered.add(identifier)
                    diagnostic = executor.submit(runner.run, 'collect diagnostics', exception=DiagnosticReportError)
                    assert isinstance(diagnostic.exception(timeout=2), DiagnosticReportError)
                    if outcome == 'encoding-error' and api_stub.isolate_id == first:
                        raise InfrastructureError('The owner requests a retry.')
            return False

        failure = None
        try:
            token = ConditionToken(check, caching=False, suppress_exceptions=False)
            verified, = configured.chain('verify', token=token, state=b'state', infrastructure_retries=1)
        except IsolateUnavailableError as error:
            failure = error

    safe_retry = outcome in (
        'queued', 'rejected', 'interrupted-rejection', 'queued-ack', 'queued-ack-unavailable', 'queued-status-unavailable',
        'partial-ack', 'encoding-error', 'lost-queue-status-unavailable', 'queued-ack-interrupted-clear', 'queued-ack-log-unavailable',
        'interrupted-before-send', 'interrupted-422',
    )
    if outcome in ('queued-ack-unavailable', 'completed-during-cancel') or outcome in queued_status:
        detail_queries = [request for request in api_stub.requests if request.method == 'GET' and request.url.path.startswith('/v1/commands/')]
        assert len(detail_queries) == int(outcome in (
            'queued-status-unavailable', 'lost-queue-status-unavailable', 'details-unavailable', 'cancelled-detail-unavailable',
        ))
    verification_targets = [] if outcome == 'encoding-error' else [first]
    if safe_retry:
        verification_targets.append(replacement)
    assert [isolate_id for isolate_id, command in submissions if command == 'verify'] == verification_targets
    if safe_retry:
        assert verified.stdout == 'verify'
        assert committed == ([] if reporter_lost else [replacement if target == 'future' else reporter])
    else:
        assert type(failure) is IsolateUnavailableError
        assert isinstance(failure.__cause__, InfrastructureError)
        assert committed == ([first if target == 'future' else reporter] if outcome in ('completed', 'completed-during-cancel') else [])


def test_scope_can_retry_after_foreground_work_overlaps_a_background_handler(configured, api_stub):
    configured.settings.retry_attempts = 1
    entered, release = threading.Event(), threading.Event()
    owner = threading.current_thread()
    infrastructure = InfrastructureError('The owner requests a retry.')
    submitted = []

    def submit(request):
        submitted.append(json.loads(request.content)['command'])
        api_stub.command_id = str(uuid4())
        return httpx.Response(202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY})

    api_stub.routes.update({
        ('POST', f'/v1/isolates/{api_stub.isolate_id}/commands'): submit,
        ('POST', '/v1/commands/results'): lambda _: result(api_stub, stdout=submitted[-1], success=submitted[-1] != 'diagnose'),
    })

    class DiagnosticError(RuntimeError):
        def __init__(self, message):
            entered.set()
            assert release.wait(2)
            super().__init__(message)

    def fail_after_diagnosis():
        with configured.scope(state=b'state') as isolate, ThreadPoolExecutor(max_workers=1) as executor:
            diagnosis = None

            def check():
                nonlocal diagnosis
                if threading.current_thread() is owner and diagnosis is None:
                    diagnosis = executor.submit(isolate.run, 'diagnose', exception=DiagnosticError)
                    assert entered.wait(2)
                return False

            try:
                token = ConditionToken(check, caching=False, suppress_exceptions=False)
                verified, = isolate.chain('verify', token=token)
                assert verified.stdout == 'verify'
            finally:
                release.set()
            failure = diagnosis.exception(timeout=2)
            assert isinstance(failure, DiagnosticError)
            raise infrastructure from failure

    with pytest.raises(InfrastructureError) as caught:
        fail_after_diagnosis()

    assert caught.value is infrastructure
    assert submitted == ['diagnose', 'verify']


@pytest.mark.parametrize('unconfirmed', [False, True])
def test_foreground_token_keeps_the_outcome_of_a_delegated_command(unconfirmed, configured, api_stub):
    configured.settings.retry_attempts = 1
    infrastructure = InfrastructureError('The owner requests another attempt.')
    reporter_id = api_stub.isolate_id
    reporter_path = f'/v1/isolates/{reporter_id}'
    api_stub.routes['POST', reporter_path + '/commands'] = lambda _: httpx.Response(
        202, json={'id': api_stub.command_id, 'queued_deadline': LIVE_EXPIRY},
    )
    if unconfirmed:
        api_stub.routes.update({
            ('GET', reporter_path): lambda _: httpx.Response(200, json={**isolate_payload(api_stub), 'id': reporter_id}),
            ('POST', '/v1/commands/results'): lambda _: result(api_stub, stdout=None, stdout_artifact_id=api_stub.artifact_id),
            ('GET', f'/v1/artifacts/{api_stub.artifact_id}/content'): lambda _: httpx.Response(503),
        })

    with configured.scope(state=b'state') as publisher, ThreadPoolExecutor(max_workers=1) as executor:
        api_stub.isolate_id = str(uuid4())

        def check():
            publication = executor.submit(copy_context().run, publisher.run, 'publish')
            if unconfirmed:
                assert isinstance(publication.exception(timeout=2), ServerUnavailableError)
            else:
                assert publication.result(timeout=2).success
            raise infrastructure

        def run():
            with configured.scope(state=b'state') as isolate:
                isolate.chain('never submitted', token=ConditionToken(check, caching=False, suppress_exceptions=False))

        with pytest.raises(IsolateUnavailableError if unconfirmed else InfrastructureError) as failed:
            run()

    assert [request.url.path for request in api_stub.requests if request.method == 'POST' and request.url.path.endswith('/commands')] == [reporter_path + '/commands']
    if unconfirmed:
        assert failed.value.__cause__ is infrastructure
    else:
        assert failed.value is infrastructure


@pytest.mark.parametrize('publish', [False, True])
def test_delegated_command_keeps_the_effect_of_its_lease_token(publish, configured, api_stub):
    configured.settings.retry_attempts = 1
    publication_checked = threading.Event()
    commands = {}
    infrastructure = InfrastructureError('The owner requests another attempt.')

    def submit(request):
        identifier = str(uuid4())
        commands[identifier] = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': identifier, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        identifier, = json.loads(request.content)['ids']
        command = commands[identifier]
        if command == 'collect':
            assert publication_checked.wait(2)
        return result(SimpleNamespace(command_id=identifier), stdout=command)

    with ExitStack() as leases, ThreadPoolExecutor(max_workers=1) as executor:
        publisher_id = api_stub.isolate_id
        publisher = leases.enter_context(configured.scope(state=b'state'))
        reporter_id = api_stub.isolate_id = str(uuid4())
        reporter = leases.enter_context(configured.scope(state=b'state'))
        api_stub.isolate_id = str(uuid4())
        api_stub.routes.update({
            **{('POST', f'/v1/isolates/{identifier}/commands'): submit for identifier in (publisher_id, reporter_id)},
            ('POST', '/v1/commands/results'): poll,
        })

        def report():
            if threading.current_thread() is reporter._lease.thread and not publication_checked.is_set():
                if publish:
                    assert publisher.run('commit report').stdout == 'commit report'
                publication_checked.set()
            return False

        def check():
            token = ConditionToken(report, caching=False, suppress_exceptions=False)
            diagnostic = executor.submit(copy_context().run, reporter.run, 'collect', token=token)
            assert diagnostic.result(timeout=2).stdout == 'collect'
            raise infrastructure

        def run():
            with configured.scope(state=b'state') as isolate:
                isolate.chain('never submitted', token=ConditionToken(check, caching=False, suppress_exceptions=False))

        with pytest.raises(IsolateUnavailableError if publish else InfrastructureError) as failed:
            run()

    assert list(commands.values()) == (['collect', 'commit report'] if publish else ['collect'])
    if publish:
        assert failed.value.__cause__ is infrastructure
    else:
        assert failed.value is infrastructure


@pytest.mark.parametrize(('callback', 'link'), [
    ('policy', 'direct'), ('token', 'direct'), ('policy', 'unrelated'), ('policy', 'alternative-cause'),
    ('delegated', 'direct'), ('delegated-other-isolate', 'direct'), ('delegated-through-token', 'direct'),
])
def test_scope_retains_completed_background_commands_with_their_failure(callback, link, configured, api_stub):  # noqa: PLR0915
    configured.settings.retry_attempts = 1
    reporter_id = api_stub.isolate_id
    runner_id = str(uuid4())
    commands = {}
    infrastructure = InfrastructureError('The owner requests a fresh lease.')

    def submit(request):
        identifier = str(uuid4())
        commands[identifier] = json.loads(request.content)['command']
        return httpx.Response(202, json={'id': identifier, 'queued_deadline': LIVE_EXPIRY})

    def poll(request):
        identifier, = json.loads(request.content)['ids']
        command = commands[identifier]
        return result(SimpleNamespace(command_id=identifier), stdout=command, success=command != 'diagnose')

    with configured.scope(state=b'state') as publisher, ThreadPoolExecutor(max_workers=2) as executor:
        api_stub.isolate_id = runner_id
        api_stub.routes.update({
            **{('POST', f'/v1/isolates/{identifier}/commands'): submit for identifier in (reporter_id, runner_id)},
            ('POST', '/v1/commands/results'): poll,
        })

        class DiagnosticError(RuntimeError):
            pass

        def report(message):
            assert publisher.run('commit report').stdout == 'commit report'
            raise DiagnosticError(message)

        class PolicyError(RuntimeError):
            def __init__(self, message):
                report(message)

        async def delegate_to_owner(runner):
            loop = asyncio.get_running_loop()

            async def publish():
                if callback == 'delegated-through-token':
                    def check():
                        assert publisher.run('commit report').stdout == 'commit report'
                        return True

                    def submit_with_token():
                        token = ConditionToken(check, caching=False, suppress_exceptions=False)
                        return publisher.chain('never submitted', token=token)

                    cancelled, = await loop.run_in_executor(executor, copy_context().run, submit_with_token)
                    return not cancelled.success
                target = runner if callback == 'delegated' else publisher
                return target.run('commit report').stdout == 'commit report'

            class DelegatingPolicyError(RuntimeError):
                def __init__(self, message):
                    posted = asyncio.run_coroutine_threadsafe(publish(), loop)
                    assert posted.result(timeout=2)
                    raise DiagnosticError(message)

            await loop.run_in_executor(executor, lambda: runner.run('diagnose', exception=DelegatingPolicyError))

        def retry_after_diagnosis():
            with configured.scope(state=b'state') as runner:
                if callback.startswith('delegated'):
                    with pytest.raises(DiagnosticError) as outcome:
                        asyncio.run(delegate_to_owner(runner))
                    diagnostic = outcome.value
                elif callback == 'policy':
                    task = executor.submit(runner.run, 'diagnose', exception=PolicyError)
                    diagnostic = task.exception(timeout=2)
                else:
                    token = ConditionToken(lambda: report('checking token'), caching=False, suppress_exceptions=False)
                    task = executor.submit(runner.chain, 'never submitted', token=token)
                    diagnostic = task.exception(timeout=2)
                assert isinstance(diagnostic, DiagnosticError)
                if link == 'direct':
                    raise infrastructure from diagnostic
                if link == 'alternative-cause':
                    try:
                        raise diagnostic
                    except DiagnosticError:
                        raise infrastructure from LookupError('A public-facing reason.')
                raise infrastructure

        with pytest.raises(InfrastructureError if link == 'unrelated' else IsolateUnavailableError) as failed:
            retry_after_diagnosis()

    assert list(commands.values()) == ([] if callback == 'token' else ['diagnose']) + ['commit report']
    if link == 'unrelated':
        assert failed.value is infrastructure
        return
    assert failed.value.__cause__ is infrastructure
    if link == 'direct':
        assert isinstance(infrastructure.__cause__, DiagnosticError)
    else:
        assert isinstance(infrastructure.__cause__, LookupError)
        assert failed.value.results == ()
