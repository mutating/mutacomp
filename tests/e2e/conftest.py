"""A local HTTP API and subprocess agent with both negotiated data transports."""

import asyncio
import hashlib
import json
import os
import shlex
import shutil
import socket
import subprocess
import tarfile
import threading
import time
from collections import deque
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryFile
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest

from tests.quic_peer import serve_peer


@pytest.fixture
def mock_api(tmp_path, monkeypatch):
    """Restore isolated source trees and run actual subprocesses behind a mock API."""
    # Exercise the relay when UDP is unavailable. quic_agent enables it again.
    monkeypatch.setenv('MC_STUN_PORT', '70000')
    state = SimpleNamespace(
        requests=[], isolates={}, commands={}, keys={}, benchmarks=[], benchmark_history=[],
        operations=[], acknowledgments=[], frame_sizes=[], limit=2 ** 30,
        candidates=[], certificate='', ack_received=threading.Event(),
        computer_id=str(uuid4()), drop_command_response=False, lose_first_result=False, renewals=0, benchmark_status=200,
        provisioning_renewals_required=0, lose_isolate_before_command=False,
        stall_response=None, response_started=threading.Event(), release_response=threading.Event(),
    )
    lock = threading.RLock()
    state.lock = lock
    files = ExitStack()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            """Keep tokens, source contents and commands out of the test runner output."""

        def respond(self, code, payload=None, content=None):
            data = b'' if code == 204 else json.dumps(payload).encode() if content is None else content
            if state.stall_response is not None:
                self.close_connection = True
            if state.stall_response == 'headers':
                state.response_started.set()
                assert state.release_response.wait(5)
            self.send_response(code)
            self.send_header('Content-Length', str(len(data)))
            if self.command == 'POST' and self.path.endswith(('/isolates', '/renew')):
                self.send_header('X-Isolate-Server-Time', datetime.now(timezone.utc).isoformat())
            if content is not None:
                self.send_header('Content-Type', 'application/octet-stream')
            try:
                self.end_headers()
                if state.stall_response == 'body':
                    state.response_started.set()
                    assert state.release_response.wait(5)
                self.wfile.write(data)
            except ConnectionError:
                pass  # The timeout tests deliberately disconnect before releasing the response.

        def handle(self):
            try:
                super().handle()
            except ConnectionResetError:
                # A client may discard a pending request while closing the relay.
                self.close_connection = True

        def do_GET(self):
            self.handle_request()

        def do_POST(self):
            self.handle_request()

        def do_DELETE(self):
            self.handle_request()

        def handle_request(self):  # noqa: PLR0911 - independent wire-level mock router.
            size = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(size)
            parsed = urlsplit(self.path)
            path = parsed.path
            with lock:
                state.requests.append((self.command, path, dict(self.headers), body))
                if path == '/health/ready':
                    return self.respond(200, {'status': 'ready'})
                if self.headers.get('Authorization') not in {
                    'Bearer valid-token', 'Bearer new-token', 'Bearer valid-company',
                }:
                    return self.respond(401, {'detail': 'Invalid or expired token'})
                if path == '/v1/auth/check':
                    return self.respond(200, {'valid': True, 'scopes': ['read', 'execute']})
                if path == '/v1/artifacts/limit':
                    return self.respond(200, state.limit)
                if path == '/v1/isolates':
                    key = self.headers['Idempotency-Key']
                    if key not in state.keys:
                        payload = json.loads(body)
                        assert 'state_artifact_id' not in payload
                        transfer = payload['transfer']
                        assert 0 <= transfer['size'] <= state.limit
                        identifier = str(uuid4())
                        root = tmp_path / 'remote' / identifier
                        root.mkdir(parents=True)
                        state.isolates[identifier] = {
                            'root': root, 'id': identifier, 'computer_id': state.computer_id,
                            'status': 'provisioning', 'renewals': 0, 'transfer': transfer, 'limit': state.limit,
                            'ticket': uuid4().hex + uuid4().hex, 'transport': None,
                            'inbox': [], 'outbox': [], 'pending': deque(), 'active': None,
                            'archive': bytearray(), 'received': False,
                            'expires_at': (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat(),
                        }
                        state.keys[key] = identifier
                    return self.respond(202, self.isolate(state.keys[key]))
                if path.startswith('/v1/isolates/'):
                    identifier = path.split('/')[3]
                    row = state.isolates[identifier]
                    if path.endswith('/offer'):
                        return self.respond(200, {'ticket': row['ticket'], 'candidates': state.candidates, 'certificate': state.certificate, 'limit': row['limit']})
                    if path.endswith('/transport'):
                        row['transport'] = json.loads(body)['transport']
                        return self.respond(200, {'transport': row['transport']})
                    if path.endswith('/relay'):
                        assert row['transport'] == 'http'
                        seq = int(parse_qs(parsed.query)['seq'][0])
                        return self.relay(row, seq, body)
                    if path.endswith('/renew'):
                        state.renewals += 1
                        row['renewals'] += 1
                        row['expires_at'] = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
                        if row['received'] and row['renewals'] >= state.provisioning_renewals_required:
                            row['status'] = 'ready'
                        return self.respond(200, self.isolate(identifier))
                    if self.command == 'DELETE':
                        for command in state.commands.values():
                            if command['isolate_id'] == identifier and command['process'].poll() is None:
                                command['process'].kill()
                                command['process'].wait(timeout=5)
                        shutil.rmtree(row['root'])
                        row['status'] = 'destroyed'
                        return self.respond(202, self.isolate(identifier))
                    if path == '/v1/isolates/' + identifier and self.command == 'GET':
                        return self.respond(200, self.isolate(identifier))
                if path.endswith('/benchmark-results'):
                    # Fixtures keep the latest suite separate from older measurements.
                    rows = state.benchmarks
                    if parse_qs(parsed.query).get('latest_only') != ['true']:
                        rows = state.benchmark_history + rows
                    return self.respond(state.benchmark_status, rows)
                return self.respond(404, {'detail': 'Resource not found'})

        def isolate(self, identifier):
            row = state.isolates[identifier]
            return {**{key: row[key] for key in ('id', 'computer_id', 'status')},
                'error': row.get('error'),
                'expires_at': row['expires_at'],
            }

        def relay(self, row, seq, body):
            if self.command == 'POST':
                assert self.headers['Content-Type'] == 'application/octet-stream'
                if seq == len(row['inbox']):
                    row['inbox'].append(body)
                    if state.agent.receive(row, body):
                        # The agent already started this command. A retried relay
                        # POST with the same sequence must not start it again.
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        self.close_connection = True
                        return None
                else:
                    assert row['inbox'][seq] == body
                return self.respond(200, {})
            assert self.command == 'GET'
            if seq == len(row['outbox']):
                if row['active'] and not row['pending']:
                    state.agent.poll_process(row)
                if not row['pending']:
                    return self.respond(204)
                row['outbox'].append(row['pending'].popleft())
            return self.respond(200, content=row['outbox'][seq])

    class Agent:
        def receive(self, row, frame):
            if frame[:1] == b'B':
                assert 0 < len(frame) - 1 <= 524288
                state.frame_sizes.append(len(frame) - 1)
                row['archive'].extend(frame[1:])
                if len(row['archive']) == row['transfer']['size']:
                    self.restore(row)
                return False
            assert frame[:1] == b'J'
            message = json.loads(frame[1:])
            op = message['op']
            state.operations.append((row['id'], message))
            if op == 'hello':
                assert message == {'op': 'hello', 'isolate_id': row['id'], 'ticket': row['ticket']}
                row['pending'].append(control(op='hello'))
            elif op == 'state':
                assert message['size'] == row['transfer']['size']
                assert message['sha256'] == row['transfer']['sha256']
            elif op == 'snapshot':
                buffer = BytesIO()
                root = row['root']
                with tarfile.open(fileobj=buffer, mode='w') as archive:
                    for item in sorted(root.rglob('*')):
                        archive.add(item, arcname=item.relative_to(root).as_posix(), recursive=False)
                snapshot = buffer.getvalue()
                row['pending'].append(control(op='snapshot', id=message['id'], **descriptor(snapshot)))
                row['pending'].extend(chunks(snapshot))
            elif op == 'run':
                assert row['status'] == 'ready'
                assert message['id'] not in state.commands
                assert row['active'] is None
                if state.lose_isolate_before_command:
                    state.lose_isolate_before_command = False
                    row.update(status='failed', error='agent_lease_expired')
                    row['pending'].append(control(op='error', error='Agent lease expired', kind='infrastructure'))
                    return False
                stdout, stderr = files.enter_context(TemporaryFile()), files.enter_context(TemporaryFile())  # noqa: SIM115 - ExitStack owns both files.
                process = subprocess.Popen(
                    message['command'] if message['shell'] else shlex.split(message['command']),
                    shell=message['shell'], cwd=row['root'] / message['cwd'],
                    env={**os.environ, **message['env']}, stdout=stdout, stderr=stderr,
                )
                row['active'] = message['id']
                state.commands[message['id']] = {
                    'process': process, 'stdout': stdout, 'stderr': stderr, 'isolate_id': row['id'],
                    'status': 'running', 'deadline': time.monotonic() + message['timeout_seconds'],
                }
                if state.drop_command_response:
                    state.drop_command_response = False
                    return True
            elif op == 'cancel':
                command = state.commands[message['id']]
                if command['process'].poll() is None:
                    command['process'].terminate()
                    command['process'].wait(timeout=5)
                    command['status'] = 'cancelled'
            else:
                assert op == 'ack'
                state.acknowledgments.append(message['id'])
                state.ack_received.set()
            return False

        def restore(self, row):
            assert hashlib.sha256(row['archive']).hexdigest() == row['transfer']['sha256']
            with tarfile.open(fileobj=BytesIO(row['archive'])) as archive:
                for member in archive:
                    target = row['root'] / member.name
                    assert not member.name.startswith('/')
                    assert '..' not in Path(member.name).parts
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                    elif member.isfile():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(archive.extractfile(member).read())
            row['received'] = True
            row['pending'].append(control(op='received'))
            if row['renewals'] >= state.provisioning_renewals_required:
                row['status'] = 'ready'

        def poll_process(self, row):
            identifier = row['active']
            command = state.commands[identifier]
            code = command['process'].poll()
            if code is None and time.monotonic() >= command['deadline']:
                command['process'].kill()
                code = command['process'].wait(timeout=5)
                command['status'] = 'timed_out'
            if code is None:
                return
            row['active'] = None
            values = {}
            streams = []
            for name in ('stdout', 'stderr'):
                command[name].seek(0)
                data = command[name].read()
                streams.append(data)
                try:
                    binary = b'\x00' in data or len(data.decode()) > 1_048_576
                except UnicodeDecodeError:
                    binary = True
                values[name] = {**descriptor(data), 'binary': binary}
            status = command['status'] if command['status'] in ('cancelled', 'timed_out') else 'completed'
            row['pending'].append(control(op='result', id=identifier, status=status, returncode=code, error=None, **values))
            for data in streams:
                row['pending'].extend(chunks(data))

    def control(**message):
        return b'J' + json.dumps(message).encode()

    def descriptor(data):
        return {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}

    def chunks(data):
        for index in range(0, len(data), 524288):
            yield b'B' + data[index:index + 524288]

    state.agent = Agent()
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    state.url = 'http://127.0.0.1:' + str(server.server_port) + '/v1'
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        for command in state.commands.values():
            if command['process'].poll() is None:
                command['process'].kill()
                command['process'].wait(timeout=5)
        files.close()


@pytest.fixture
def cli_environment(mock_api, tmp_path):
    """Subprocesses use an explicit fake vault and only the loopback API."""
    root = Path(__file__).resolve().parents[2]
    return {
        **os.environ, 'PYTHONPATH': str(root), 'PYTHON_KEYRING_BACKEND': 'tests.keyring_backend.FileKeyring',
        'MUTACOMP_TEST_KEYRING': str(tmp_path / 'test-vault.json'), 'MUTACOMP_API_URL': mock_api.url,
        'MUTACOMP_POLL_INTERVAL': '0.01', 'MUTACOMP_RETRY_BACKOFF': '0.0',
        'HOME': str(tmp_path), 'USERPROFILE': str(tmp_path),
    }


async def _next_frame(reader):
    length = int.from_bytes(await reader.readexactly(4), 'big')
    assert 1 < length <= 2_228_224 + 1
    return await reader.readexactly(length)


async def _exchange(reader, writer, mock_api, failures):
    incoming = None
    try:
        frame = await _next_frame(reader)
        hello = json.loads(frame[1:])
        assert hello['op'] == 'hello'
        row = mock_api.isolates[hello['isolate_id']]
        assert hello['ticket'] == row['ticket']
        while True:
            with mock_api.lock:
                if frame is not None:
                    mock_api.agent.receive(row, frame)
                    frame = None
                    incoming = asyncio.create_task(_next_frame(reader))
                if row['active']:
                    mock_api.agent.poll_process(row)
                    if mock_api.lose_first_result and row['active'] is None:
                        # The side effect is durable, but the result never reaches the client.
                        mock_api.lose_first_result = False
                        writer.close()
                        return
                while row['pending']:
                    response = row['pending'].popleft()
                    writer.write(len(response).to_bytes(4, 'big') + response)
            await writer.drain()
            done, _ = await asyncio.wait([incoming], timeout=0.01 if row['active'] else None)
            if done:
                frame = incoming.result()
    except (EOFError, OSError):
        pass
    except Exception as error:  # noqa: BLE001 - surface errors from the server thread at teardown.
        failures.append(error)
        writer.close()
    finally:
        if incoming is not None:
            incoming.cancel()
            await asyncio.gather(incoming, return_exceptions=True)


@pytest.fixture
def quic_agent(mock_api, monkeypatch):
    """Serve the same agent over loopback UDP, independently of the HTTP relay."""
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    failures = []
    with serve_peer(lambda reader, writer: _exchange(reader, writer, mock_api, failures)) as offer:
        mock_api.candidates, mock_api.certificate = offer
        yield mock_api
    assert not failures
