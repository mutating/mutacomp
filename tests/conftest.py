"""Isolate credentials, settings and HTTP without touching the user's keychain."""

import gc
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from queue import Empty, Queue
from types import SimpleNamespace
from uuid import uuid4

import httpx
import keyring
import pytest

import mutacomp.api as api_module
import mutacomp.auth
from mutacomp import MutacompManager, Settings
from mutacomp.addresses import AddressCache


@pytest.fixture
def paused_cyclic_gc():
    """Expose unwanted cycles and restore the collector even on a failed assertion."""
    enabled = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if enabled:
            gc.enable()
        gc.collect()


@pytest.fixture
def byte_stream():
    """Keep chunk boundaries visible to exercise cumulative transport limits."""
    class Stream(httpx.SyncByteStream):
        def __init__(self, chunks):
            self.chunks = chunks

        def __iter__(self):
            yield from self.chunks
    return Stream


@pytest.fixture(autouse=True)
def clean_environment(tmp_path, monkeypatch):
    """Give each test fresh settings and a keychain which cannot reach OS secrets."""
    for name in list(os.environ):
        # Coverage selectors must reach subprocesses with the same branch mode.
        if name.startswith('MUTACOMP_') and not name.startswith('MUTACOMP_COVERAGE_'):
            monkeypatch.delenv(name)
    if os.environ.get('COVERAGE_PROCESS_START'):
        monkeypatch.setenv('COVERAGE_FILE', str(Path(__file__).resolve().parents[1] / '.coverage'))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(api_module, '_default_cache', AddressCache())
    values, reads, writes = {}, [], []

    def get(service, username):
        reads.append((service, username))
        return values.get((service, username))

    def put(service, username, value):
        writes.append((service, username, value))
        values[service, username] = value

    monkeypatch.setattr(keyring, 'get_password', get)
    monkeypatch.setattr(keyring, 'set_password', put)
    return SimpleNamespace(values=values, reads=reads, writes=writes)


@pytest.fixture
def terminal(monkeypatch):
    """Advertise terminal capability only when getpass itself is replaced by a test."""
    monkeypatch.setattr(sys.stdin, 'isatty', lambda: True)
    monkeypatch.setattr(mutacomp.auth, 'sys', SimpleNamespace(
        stdin=sys.stdin, stderr=SimpleNamespace(isatty=lambda: True),
        stdout=SimpleNamespace(write=lambda value: sys.stdout.write(value)),
    ))


@pytest.fixture
def api_stub(monkeypatch):
    """A bounded HTTPX transport implementing the public API's default happy path."""
    state = SimpleNamespace(
        requests=[], routes={}, clients=[], isolate_id=str(uuid4()), computer_id=str(uuid4()),
        content=b'snapshot', limit=2 ** 30, channels=[], operations=[], commands=[],
        offer={'candidates': ['192.0.2.1:1234'], 'certificate': 'certificate', 'ticket': 'ab' * 32},
        on_send={}, on_receive=None, on_connect=None,
    )

    def handler(request):
        reply = dispatch(request)
        if request.method == 'POST' and request.url.path.endswith(('/isolates', '/renew')):
            reply.headers.setdefault('X-Isolate-Server-Time', datetime.now(timezone.utc).isoformat())
        return reply

    def dispatch(request):  # noqa: PLR0911 - independent mock API route dispatch.
        state.requests.append(request)
        route = state.routes.get((request.method, request.url.path))
        if route is not None:
            return route(request)
        now = datetime.now(timezone.utc)
        path = request.url.path
        isolate = {
            'id': state.isolate_id, 'computer_id': state.computer_id, 'status': 'ready',
            'expires_at': (now + timedelta(seconds=60)).isoformat(),
        }
        if path == '/health/ready':
            return httpx.Response(200, json={'status': 'ready'})
        if path == '/v1/auth/check':
            return httpx.Response(200, json={'valid': True, 'scopes': ['read', 'execute']})
        if path == '/v1/artifacts/limit':
            return httpx.Response(200, json=state.limit)
        if path == '/v1/isolates':
            return httpx.Response(202, json={**isolate, 'status': 'provisioning'})
        if path.endswith('/offer'):
            return httpx.Response(200, json={**state.offer, 'limit': state.limit})
        if path.endswith('/renew') or (path.endswith(state.isolate_id) and request.method == 'GET'):
            return httpx.Response(200, json=isolate)
        if request.method == 'DELETE':
            return httpx.Response(202, json={**isolate, 'status': 'destroying'})
        if path.endswith('/benchmark-results'):
            return httpx.Response(200, json=[])
        raise AssertionError((request.method, path))

    class Peer:
        transport = 'p2p'

        def __init__(self, api):
            self.api = api
            self.candidates = ['192.0.2.2:1235']
            self.closed = False
            self.incoming = Queue()
            self.archive = bytearray()
            self.state_header = None
            state.channels.append(self)

        def connect(self, isolate_id, offer, timeout):
            assert isolate_id == state.isolate_id
            assert {k: v for k, v in offer.items() if k != 'limit'} == state.offer
            assert timeout > 0
            if state.on_connect:
                state.on_connect(self)

        def send(self, frame, timeout, *, on_submit=None):
            assert not self.closed
            assert timeout > 0
            if on_submit is not None:
                on_submit()
            if frame[:1] == b'B':
                assert 0 < len(frame) - 1 <= 524288
                self.archive.extend(frame[1:])
                if len(self.archive) == self.state_header['size']:
                    self.received()
                return
            assert frame[:1] == b'J'
            message = json.loads(frame[1:])
            state.operations.append(message)
            op = message['op']
            if op == 'run':
                state.commands.append(message)
            if op in state.on_send:
                state.on_send[op](self, message)
            elif op == 'state':
                self.state_header = message
                if message['size'] == 0:
                    self.received()
            elif op == 'run':
                self.result(message)
            elif op == 'snapshot':
                self.control(op='snapshot', id=message['id'], **self.descriptor(state.content))
                self.data(state.content)
            else:
                assert op == 'ack'

        def received(self):
            assert self.state_header['sha256'] == hashlib.sha256(self.archive).hexdigest()
            self.control(op='received')

        def result(self, message, *, status='completed', returncode=0, stdout=b'ok\n', stderr=b'', binary=False, error=None):  # noqa: PLR0913
            self.control(
                op='result', id=message['id'], status=status, returncode=returncode, error=error,
                stdout={**self.descriptor(stdout), 'binary': binary},
                stderr={**self.descriptor(stderr), 'binary': binary},
            )
            self.data(stdout)
            self.data(stderr)

        @staticmethod
        def descriptor(content):
            return {'size': len(content), 'sha256': hashlib.sha256(content).hexdigest()}

        def control(self, **message):
            self.incoming.put(b'J' + json.dumps(message).encode())

        def data(self, content):
            for start in range(0, len(content), 524288):
                self.incoming.put(b'B' + content[start:start + 524288])

        def pending_read(self):
            return lambda: getattr(self, 'early_reply', None)

        def receive(self, timeout):
            if state.on_receive is not None:
                return state.on_receive(self, timeout)
            try:
                return self.incoming.get(timeout=min(timeout, 0.05))
            except Empty:
                return None

        def close(self, *, wait=True):
            self.close_wait = wait
            self.closed = True

    monkeypatch.setattr('mutacomp.channel.Channel', Peer)
    original = httpx.Client

    def client(*args, **kwargs):
        kwargs['transport'] = httpx.MockTransport(handler)
        instance = original(*args, **kwargs)
        state.clients.append(instance)
        return instance

    monkeypatch.setattr(httpx, 'Client', client)
    return state


@pytest.fixture
def configured(request, monkeypatch):
    """A credentialed manager with fast polling and no real HTTP or keychain access."""
    request.getfixturevalue('api_stub')
    monkeypatch.setenv('MUTACOMP_TOKEN', 'valid-token')
    return MutacompManager(settings=Settings(poll_interval=0.01, retry_backoff=0.0))
