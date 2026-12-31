"""Local DNS scenarios for address failover and preferred-address caching."""

import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Tuple
from weakref import WeakSet, ref

import httpcore
import httpx
import pytest

import mutacomp.addresses as addresses_module
import mutacomp.api as api_module
from mutacomp.addresses import (
    AddressBackend,
    AddressCache,
    AddressTransport,
    address_key,
    default_cache_path,
    preferred_first,
)
from mutacomp.api import API
from mutacomp.channel import Channel
from mutacomp.errors import (
    ProtocolError,
    ServerUnavailableError,
    UnconfirmedResponseError,
)
from mutacomp.settings import Settings

DEAD_ADDRESS = '::1'
ALIVE_ADDRESS = '127.0.0.1'
TEST_HOST = 'api.mutacomp.test'
AUTH_RESPONSE = b'{"valid":true,"scopes":["read","execute"]}'


def _read_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    while packet[offset]:
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            return '.'.join(labels), offset + 2
        labels.append(packet[offset + 1:offset + 1 + length].decode('ascii'))
        offset += length + 1
    return '.'.join(labels), offset + 1


class LocalDNS:
    """A tiny UDP DNS server with mutable A records for the test host."""

    def __init__(self, answers: List[str]) -> None:
        self.answers = answers
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1', 0))
        self.port = self.socket.getsockname()[1]
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.socket.settimeout(0.1)
        while not self.closed.is_set():
            try:
                query, client = self.socket.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.socket.sendto(self._response(query), client)

    def _response(self, query: bytes) -> bytes:
        _, question_end = _read_name(query, 12)
        question = query[12:question_end + 4]
        answers = b''
        for address in self.answers:
            if ':' in address:
                record_type, data = 28, socket.inet_pton(socket.AF_INET6, address)
            else:
                record_type, data = 1, socket.inet_aton(address)
            answers += b'\xc0\x0c' + struct.pack('!HHIH', record_type, 1, 0, len(data)) + data
        return query[:2] + struct.pack('!HHHHH', 0x8180, 1, len(self.answers), 0, 0) + question + answers

    def resolve(self, host: str, port: int) -> List[addresses_module.AddressInfo]:
        assert host == TEST_HOST
        query = (
            b'\x12\x34' + struct.pack('!HHHHH', 0x0100, 1, 0, 0, 0)
            + b''.join(bytes((len(label),)) + label.encode('ascii') for label in host.split('.')) + b'\x00'
            + struct.pack('!HH', 1, 1)
        )
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            client.settimeout(2)
            client.sendto(query, ('127.0.0.1', self.port))
            response, _ = client.recvfrom(4096)
        finally:
            client.close()
        _, flags, questions, answers_count, _, _ = struct.unpack('!HHHHHH', response[:12])
        assert flags & 0xF == 0
        offset = 12
        for _ in range(questions):
            _, offset = _read_name(response, offset)
            offset += 4
        result: List[addresses_module.AddressInfo] = []
        for _ in range(answers_count):
            _, offset = _read_name(response, offset)
            record_type, record_class, _, length = struct.unpack('!HHIH', response[offset:offset + 10])
            offset += 10
            answer = response[offset:offset + length]
            offset += length
            if record_type == 1 and record_class == 1:
                result.append((socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (socket.inet_ntoa(answer), port)))
            elif record_type == 28 and record_class == 1:
                result.append((
                    socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST,
                    (socket.inet_ntop(socket.AF_INET6, answer), port, 0, 0),
                ))
        return result

    def close(self) -> None:
        self.closed.set()
        self.socket.close()
        self.thread.join(1)


class AuthServer:
    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def handle(self) -> None:
                # Interrupted HTTP/1.1 clients may reset while we wait for another request.
                with suppress(ConnectionResetError):
                    super().handle()

            def _respond(self) -> None:
                body = AUTH_RESPONSE if self.path == '/v1/auth/check' else b'{}'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._respond()

            def do_DELETE(self) -> None:
                self._respond()

            def log_message(self, *_args: object) -> None:
                pass

        self.server = ThreadingHTTPServer((ALIVE_ADDRESS, 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(1)


CERTIFICATES = Path(__file__).with_name('certs')
CERTIFICATE = CERTIFICATES / 'api.mutacomp.test.crt'
PRIVATE_KEY = CERTIFICATES / 'api.mutacomp.test.key'


class SlowHeaderServer:
    """Send an endless gzip filename so decoded chunks never reach the API loop."""

    def __init__(self) -> None:
        self.socket = socket.socket()
        self.socket.bind((ALIVE_ADDRESS, 0))
        self.socket.listen()
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.closed.is_set():
            try:
                connection, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(1)
                try:
                    request = b''
                    while b'\r\n\r\n' not in request:
                        chunk = connection.recv(4096)
                        if not chunk:
                            return
                        request += chunk
                    connection.sendall(
                        b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n'
                        b'Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n',
                    )
                    prefix = b'\x1f\x8b\x08\x08\x00\x00\x00\x00\x00\xff' + b'A' * 22
                    for index in range(60):
                        data = prefix if index == 0 else b'A' * 32
                        if self.closed.wait(0.05):
                            return
                        connection.sendall(('%x\r\n' % len(data)).encode('ascii') + data + b'\r\n')
                    connection.sendall(b'0\r\n\r\n')
                except OSError:
                    return

    def close(self) -> None:
        self.closed.set()
        self.socket.close()
        self.thread.join(1)


class SlowHeadersServer:
    """Trickle header lines within the per-read timeout but past the total budget."""

    def __init__(self) -> None:
        self.socket = socket.socket()
        self.socket.bind((ALIVE_ADDRESS, 0))
        self.socket.listen()
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.closed.is_set():
            try:
                connection, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(1)
                try:
                    request = b''
                    while b'\r\n\r\n' not in request:
                        chunk = connection.recv(4096)
                        if not chunk:
                            return
                        request += chunk
                    connection.sendall(b'HTTP/1.1 200 OK\r\n')
                    for index in range(40):
                        if self.closed.wait(0.05):
                            return
                        connection.sendall(('X-Slow-%d: value\r\n' % index).encode('ascii'))
                    connection.sendall(b'Content-Length: 2\r\nConnection: close\r\n\r\n{}')
                except OSError:
                    return

    def close(self) -> None:
        self.closed.set()
        self.socket.close()
        self.thread.join(1)


class DelayedHeadersBodyServer:
    """Delay headers, then send the body after a fresh timeout window."""

    def __init__(self) -> None:
        self.socket = socket.socket()
        self.socket.bind((ALIVE_ADDRESS, 0))
        self.socket.listen()
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.closed.is_set():
            try:
                connection, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with connection:
                connection.settimeout(2)
                try:
                    request = b''
                    while b'\r\n\r\n' not in request:
                        chunk = connection.recv(4096)
                        if not chunk:
                            return
                        request += chunk
                    if self.closed.wait(1.2):
                        return
                    connection.sendall(
                        b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(AUTH_RESPONSE)).encode('ascii')
                        + b'\r\nConnection: close\r\n\r\n',
                    )
                    if self.closed.wait(1.2):
                        return
                    connection.sendall(AUTH_RESPONSE)
                except OSError:
                    return

    def close(self) -> None:
        self.closed.set()
        self.socket.close()
        self.thread.join(1)


class TLSServer:
    """A local HTTPS server with a certificate for TEST_HOST."""

    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b'{}'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        self.server = ThreadingHTTPServer((ALIVE_ADDRESS, 0), Handler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERTIFICATE, PRIVATE_KEY)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(1)


class ResetServer:
    """Accept TCP connections and close them without an HTTP response."""

    def __init__(self) -> None:
        self.socket = socket.socket()
        self.socket.bind((ALIVE_ADDRESS, 0))
        self.socket.listen()
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.closed = threading.Event()
        self.connections = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.closed.is_set():
            try:
                connection, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            connection.close()

    def close(self) -> None:
        self.closed.set()
        self.socket.close()
        self.thread.join(1)


@pytest.fixture
def auth_server():
    server = AuthServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def reset_server():
    server = ResetServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def slow_headers_server():
    server = SlowHeadersServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def delayed_headers_body_server():
    server = DelayedHeadersBodyServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def slow_header_server():
    server = SlowHeaderServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def tls_server():
    server = TLSServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def dns():
    servers = []

    def start(answers: List[str]) -> LocalDNS:
        server = LocalDNS(answers)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def settings(port: int, *, request_timeout: float = 5.0) -> Settings:
    return Settings(
        api_url=f'http://{TEST_HOST}:{port}/v1',
        request_timeout=request_timeout,
        retry_attempts=1,
    )


def check(port: int, resolver: addresses_module.Resolver, cache: AddressCache, *, request_timeout: float = 5.0) -> None:
    with closing(API(settings(port, request_timeout=request_timeout), 'valid-token', resolver=resolver, cache=cache)) as api:
        api.check()


def records(*ports: int) -> List[addresses_module.AddressInfo]:
    return [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, port))
        for port in ports
    ]


@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('retry', [None, '429', 'disconnect', 'partial'])
def test_relay_posts_release_frame_requests_before_collection(auth_server, monkeypatch, retry):
    """A live connection must not keep previous upload frames until cyclic GC.

    Use real HTTPX request hooks to observe requests without owning them.
    Retry a 429 and a lost reply before or after headers. No discarded
    attempt should keep the body.
    """
    handler = auth_server.server.RequestHandlerClass
    received = []

    def accept(server):
        received.append(server.rfile.read(int(server.headers['Content-Length'])))
        if retry in ('disconnect', 'partial') and len(received) % 2:
            if retry == 'partial':
                server.send_response(200)
                server.send_header('Content-Length', '2')
                server.end_headers()
                server.wfile.write(b'{')
            server.close_connection = True
        elif retry == '429' and len(received) % 2:
            server.send_response(429)
            server.send_header('Content-Length', '0')
            server.end_headers()
        else:
            server._respond()

    monkeypatch.setattr(handler, 'protocol_version', 'HTTP/1.1')
    monkeypatch.setattr(handler, 'do_POST', accept, raising=False)
    port = auth_server.port
    requests = []
    config = settings(port)
    config.retry_backoff = 0
    config.retry_attempts = attempts = 2 if retry else 1
    with closing(API(config, 'token', resolver=lambda *_: records(port), cache=AddressCache())) as api:
        api._client.event_hooks['request'].append(lambda request: requests.append(ref(request)))
        for seq in range(2):
            reply = api.request('POST', f'isolates/id/relay?seq={seq}', content=b'B' + bytes([seq]))
            assert reply.status_code == 200
            assert len(requests) == (seq + 1) * attempts
            assert all(request() is None for request in requests)
        assert received == [b'B\x00'] * attempts + [b'B\x01'] * attempts


def test_exhausted_relay_retry_retains_last_network_trace(auth_server, monkeypatch):
    """Discarding a retry must preserve the final error for diagnostics.

    Close both HTTP connections after reading the frame. Only the first
    failure is recoverable. Inspect the second through the API error.
    """
    released = []
    release = api_module.release_transport_error

    def observe(error):
        released.append(error)
        release(error)

    monkeypatch.setattr(api_module, 'release_transport_error', observe)
    monkeypatch.setattr(addresses_module, 'release_transport_error', observe)

    def disconnect(server):
        server.rfile.read(int(server.headers['Content-Length']))
        server.close_connection = True

    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'do_POST', disconnect, raising=False)
    port = auth_server.port
    config = settings(port)
    config.retry_backoff = 0
    config.retry_attempts = 2
    requests = []
    with closing(API(config, 'token', resolver=lambda *_: records(port), cache=AddressCache())) as api:
        api._client.event_hooks['request'].append(requests.append)
        with pytest.raises(ServerUnavailableError) as caught:
            api.request('POST', 'isolates/id/relay?seq=0', content=b'Bdata')
    assert len(requests) == 2
    failure = caught.value.__context__
    assert isinstance(failure, httpx.RemoteProtocolError)
    assert failure.request is requests[1]
    assert len(released) == 1
    assert released[0].request is requests[0]
    assert isinstance(failure.__cause__, httpcore.RemoteProtocolError)
    assert failure.__cause__.__traceback__ is not None


def test_retry_preserves_resolver_traceback(auth_server):
    """A resolver may save its own httpcore failure for later inspection.

    Fail DNS once in a decorated lookup. Its contextlib wrapper belongs
    to the caller, so its arguments must survive the successful retry.
    """
    saved = []
    port = auth_server.port

    @contextmanager
    def context():
        yield

    @context()
    def lookup(host):
        raise httpcore.ConnectError(host)

    def resolver(host, _port):
        if saved:
            return records(port)
        try:
            lookup(host)
        except httpcore.ConnectError as cause:
            wrapper = cause.__traceback__.tb_next.tb_frame
            saved.append((cause, cause.__traceback__, wrapper.f_locals.copy()))
            raise httpx.ConnectError('retry lookup') from cause

    config = settings(port)
    config.retry_backoff = 0
    config.retry_attempts = 2
    with closing(API(config, 'token', resolver=resolver, cache=AddressCache())) as api:
        api.check()
    (failure, original, arguments), = saved
    assert original is not None
    assert failure.__traceback__ is original
    assert arguments
    assert original.tb_next.tb_frame.f_locals == arguments


@pytest.mark.usefixtures('paused_cyclic_gc')
def test_address_failover_releases_post_before_collection(auth_server, monkeypatch):
    """The first connection fails before sending, so no API retry is needed.

    Keep a non-listening socket bound to prevent port reuse. A successful
    second address must release the request even before cyclic collection.
    """
    handler = auth_server.server.RequestHandlerClass

    def accept(server):
        server.rfile.read(int(server.headers['Content-Length']))
        server._respond()

    monkeypatch.setattr(handler, 'do_POST', accept, raising=False)
    requests = []
    port = auth_server.port
    with socket.socket() as closed:
        closed.bind((ALIVE_ADDRESS, 0))
        resolver = lambda *_: records(closed.getsockname()[1], port)
        with closing(API(settings(port), 'token', resolver=resolver, cache=AddressCache())) as api:
            api._client.event_hooks['request'].append(lambda request: requests.append(ref(request)))
            assert api.request('POST', 'isolates/id/relay?seq=0', content=b'Bdata').status_code == 200
            transport = api._client._transport
            assert isinstance(transport, AddressTransport)
            assert len(transport._transports) == 2
            assert len(requests) == 1
            assert requests[0]() is None


@pytest.mark.usefixtures('paused_cyclic_gc')
def test_cached_retry_response_releases_failed_alternate(auth_server, reset_server, monkeypatch):
    """Keep a 503 when the next address disconnects, then succeed on retry.

    Both HTTP requests must become unreachable even though the error on
    the second address was hidden by the saved response.
    """
    calls = []
    requests = []
    port = auth_server.port

    def first_address(server):
        calls.append(server.path)
        if len(calls) == 1:
            server.send_response(503)
            server.send_header('Content-Length', '0')
            server.end_headers()
        else:
            server._respond()

    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'do_GET', first_address)
    config = settings(port)
    config.retry_backoff = 0
    config.retry_attempts = 2
    resolver = lambda *_: records(port, reset_server.port)
    with closing(API(config, 'token', resolver=resolver, cache=AddressCache())) as api:
        api._client.event_hooks['request'].append(lambda request: requests.append(ref(request)))
        api.check()
        assert reset_server.connections == 1
        assert len(requests) == 2
        assert all(request() is None for request in requests)


def test_api_skip_body_response_caches_the_answer(tmp_path, auth_server):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    with closing(API(settings(auth_server.port), 'valid-token', resolver=lambda _host, _port: records(auth_server.port), cache=cache)) as api:
        reply = api.request('DELETE', 'isolates/example', body='skip')
        assert reply.content == b''
        assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert AddressCache(path).preferred(TEST_HOST) == ALIVE_ADDRESS


def test_api_uses_the_module_default_cache(tmp_path, dns, auth_server, monkeypatch):
    path = tmp_path / 'default-addresses.json'
    monkeypatch.setattr(api_module, '_default_cache', AddressCache(path))
    with closing(API(settings(auth_server.port), 'valid-token', resolver=dns([ALIVE_ADDRESS]).resolve)) as api:
        api.check()
    assert path.exists()
    assert AddressCache(path).preferred(TEST_HOST) == ALIVE_ADDRESS


def test_transports_create_pools_without_a_keepalive_expiry(tmp_path, auth_server):
    """A client idle timeout would arm httpcore's racy expiry deadline (encode/httpcore#1027)."""
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(auth_server.port)
    with closing(API(settings(auth_server.port), 'valid-token', resolver=resolver, cache=cache)) as api:
        api.check()
        api.check()
        transport = api._client._transport
        assert isinstance(transport, AddressTransport)
        assert transport._transports
        for inner in transport._transports.values():
            assert inner._pool._keepalive_expiry is None


def test_dns_failover_uses_the_next_address_and_remembers_it(tmp_path, auth_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    with closing(socket.socket()) as closed:
        closed.bind((ALIVE_ADDRESS, 0))
        dead_port = closed.getsockname()[1]
        resolver = lambda _host, _port: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, dead_port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, auth_server.port)),
        ]
        check(auth_server.port, resolver, cache)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert AddressCache(tmp_path / 'addresses.json').preferred(TEST_HOST) == ALIVE_ADDRESS


def test_exhausted_host_reset_preserves_other_failed_addresses(tmp_path):
    other = 'other.example'
    other_record = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, other, ('192.0.2.9', 80))

    def resolve(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, host, ('192.0.2.1', port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, host, ('192.0.2.2', port)),
        ]

    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), resolve)
    for record in resolve(TEST_HOST, 80):
        transport._failed.add((TEST_HOST, address_key(record)))
    transport._failed.add((other, address_key(other_record)))
    assert [record[4][0] for record in transport._ordered(TEST_HOST, 80)] == ['192.0.2.1', '192.0.2.2']
    assert transport._failed == {(other, address_key(other_record))}


def test_dns_failover_uses_an_available_first_address(tmp_path, auth_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    with closing(socket.socket()) as closed:
        closed.bind((ALIVE_ADDRESS, 0))
        dead_port = closed.getsockname()[1]
        resolver = lambda _host, _port: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, auth_server.port)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, dead_port)),
        ]
        check(auth_server.port, resolver, cache)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS


def test_dns_failover_updates_a_stale_cached_address(tmp_path, reset_server, auth_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    cache.remember(TEST_HOST, '203.0.113.9')
    resolver = lambda _host, _port: records(reset_server.port, auth_server.port)
    check(auth_server.port, resolver, cache)
    assert reset_server.connections == 1
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS


def test_http_failure_at_the_first_address_tries_the_next_and_does_not_poison_cache(tmp_path, reset_server, auth_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(reset_server.port, auth_server.port)
    check(auth_server.port, resolver, cache)
    assert reset_server.connections == 1
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS


def test_http_failure_does_not_cache_an_address(tmp_path, reset_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(reset_server.port)
    with pytest.raises(ServerUnavailableError):
        check(reset_server.port, resolver, cache, request_timeout=0.4)
    assert cache.preferred(TEST_HOST) is None


def test_dns_failover_reports_unavailable_when_all_addresses_fail(tmp_path, reset_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(reset_server.port)
    with pytest.raises(ServerUnavailableError):
        check(reset_server.port, resolver, cache, request_timeout=0.4)
    assert cache.preferred(TEST_HOST) is None


def test_preferred_first_rotates_only_for_a_known_address():
    first = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    assert preferred_first([first, second], None) == [first, second]
    assert preferred_first([first, second], '192.0.2.2') == [second, first]
    assert preferred_first([first, second], '192.0.2.3') == [first, second]


def test_address_cache_ignores_missing_malformed_irrelevant_and_deep_files(tmp_path):
    assert AddressCache(tmp_path / 'missing.json').preferred(TEST_HOST) is None

    malformed = tmp_path / 'malformed.json'
    malformed.write_text('{', encoding='utf-8')
    assert AddressCache(malformed).preferred(TEST_HOST) is None

    array = tmp_path / 'array.json'
    array.write_text('[]', encoding='utf-8')
    assert AddressCache(array).preferred(TEST_HOST) is None

    deep = tmp_path / 'deep.json'
    deep.write_text('[' * 10000 + ']' * 10000, encoding='utf-8')
    assert AddressCache(deep).preferred(TEST_HOST) is None

    invalid = tmp_path / 'invalid-utf8.json'
    invalid.write_bytes(b'\xff\xfe')
    assert AddressCache(invalid).preferred(TEST_HOST) is None

    filtered = tmp_path / 'filtered.json'
    filtered.write_text(json.dumps({TEST_HOST: 1, 'other': ALIVE_ADDRESS}), encoding='utf-8')
    assert AddressCache(filtered).preferred(TEST_HOST) is None
    assert AddressCache(filtered).preferred('other') == ALIVE_ADDRESS


def test_address_cache_merges_other_process_updates_and_is_best_effort(tmp_path):
    path = tmp_path / 'addresses.json'
    first = AddressCache(path)
    assert first.preferred('a.example') is None
    AddressCache(path).remember('a.example', '203.0.113.1')
    first.remember('b.example', '192.0.2.1')
    fresh = AddressCache(path)
    assert fresh.preferred('a.example') == '203.0.113.1'
    assert fresh.preferred('b.example') == '192.0.2.1'
    AddressCache(path).remember('a.example', '198.51.100.1')
    assert fresh.preferred('a.example') == '198.51.100.1'

    memory = AddressCache()
    memory.remember(TEST_HOST, ALIVE_ADDRESS)
    memory.remember(TEST_HOST, ALIVE_ADDRESS)
    assert memory.preferred(TEST_HOST) == ALIVE_ADDRESS

    blocked = AddressCache(tmp_path)
    blocked.remember(TEST_HOST, ALIVE_ADDRESS)
    blocked.remember('other', DEAD_ADDRESS)
    assert blocked.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert blocked.preferred('other') == DEAD_ADDRESS


def test_address_cache_keeps_file_entries_when_reads_fail(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'other': '198.51.100.1'}), encoding='utf-8')
    cache = AddressCache(path)
    original_read = Path.read_text
    monkeypatch.setattr(Path, 'read_text', lambda *_args, **_kwargs: (_ for _ in ()).throw(PermissionError('denied')))
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    monkeypatch.setattr(Path, 'read_text', original_read)
    assert json.loads(path.read_text(encoding='utf-8')) == {'other': '198.51.100.1'}
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS


def test_address_cache_retains_loaded_memory_when_a_later_read_fails(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a': '203.0.113.1', 'b': '192.0.2.1'}), encoding='utf-8')
    cache = AddressCache(path)
    assert cache.preferred('a') == '203.0.113.1'
    assert cache.preferred('b') == '192.0.2.1'
    original_read = Path.read_text
    monkeypatch.setattr(Path, 'read_text', lambda *_args, **_kwargs: (_ for _ in ()).throw(PermissionError('denied')))
    assert cache.preferred('a') == '203.0.113.1'
    assert cache.preferred('b') == '192.0.2.1'
    monkeypatch.setattr(Path, 'read_text', original_read)
    assert cache.preferred('a') == '203.0.113.1'


def test_address_cache_keeps_unreadable_same_host_observation(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({TEST_HOST: DEAD_ADDRESS}), encoding='utf-8')
    cache = AddressCache(path)
    original_read = Path.read_text
    monkeypatch.setattr(Path, 'read_text', lambda *_args, **_kwargs: (_ for _ in ()).throw(PermissionError('denied')))
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    monkeypatch.setattr(Path, 'read_text', original_read)
    cache.flush()
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert json.loads(path.read_text(encoding='utf-8')) == {TEST_HOST: ALIVE_ADDRESS}


def test_address_cache_clears_stale_memory_for_a_missing_file(tmp_path):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    path.unlink()
    assert cache.preferred(TEST_HOST) is None


@pytest.mark.parametrize('payload', [
    '{', b'\xff\xfe', '[]', json.dumps({TEST_HOST: 1, 'other': ALIVE_ADDRESS}),
    '[' * 10000 + ']' * 10000,
])
def test_address_cache_clears_stale_memory_for_malformed_files(payload, tmp_path):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    if isinstance(payload, bytes):
        path.write_bytes(payload)
    else:
        path.write_text(payload, encoding='utf-8')
    assert cache.preferred(TEST_HOST) is None


def test_address_cache_retains_memory_when_a_save_fails(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({TEST_HOST: DEAD_ADDRESS}), encoding='utf-8')
    cache = AddressCache(path)
    assert cache.preferred(TEST_HOST) == DEAD_ADDRESS
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert not list(tmp_path.glob('.addresses-*'))


def test_address_cache_saves_temporary_files_in_the_cache_directory(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    calls = []
    original = addresses_module.tempfile.mkstemp

    def spy(*args, **kwargs):
        calls.append(kwargs.get('dir'))
        return original(*args, **kwargs)

    monkeypatch.setattr(addresses_module.tempfile, 'mkstemp', spy)
    AddressCache(path).remember(TEST_HOST, ALIVE_ADDRESS)
    assert calls == [str(tmp_path)]
    assert not list(tmp_path.glob('.addresses-*'))


def test_address_cache_removes_a_stale_lock_and_times_out_a_live_one(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('stale', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    cache = AddressCache(path)
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert not lock.exists()

    lock.write_text('live', encoding='utf-8')
    ticks = iter((0.0, 0.5, 2.0))
    monkeypatch.setattr(addresses_module.time, 'monotonic', lambda: next(ticks, 2.0))
    monkeypatch.setattr(addresses_module.time, 'sleep', lambda _delay: None)
    cache.remember('other', DEAD_ADDRESS)
    assert cache.preferred('other') == DEAD_ADDRESS
    assert lock.exists()


def test_address_cache_merges_pending_memory_after_a_failed_save(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('a.example', '192.0.2.1')
    monkeypatch.setattr(Path, 'replace', original_replace)
    cache.remember('b.example', '192.0.2.2')
    assert cache.preferred('a.example') == '192.0.2.1'
    assert cache.preferred('b.example') == '192.0.2.2'
    assert json.loads(path.read_text(encoding='utf-8')) == {
        'a.example': '192.0.2.1', 'b.example': '192.0.2.2',
    }


def test_address_cache_only_merges_dirty_hosts(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a': '203.0.113.1', 'b': '192.0.2.1'}), encoding='utf-8')
    cache = AddressCache(path)
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('b', '192.0.2.2')
    monkeypatch.setattr(Path, 'replace', original_replace)
    AddressCache(path).remember('a', '198.51.100.9')
    cache.remember('c', '192.0.2.3')
    assert json.loads(path.read_text(encoding='utf-8')) == {
        'a': '198.51.100.9', 'b': '192.0.2.2', 'c': '192.0.2.3',
    }
    AddressCache(path).remember('b', '198.51.100.9')
    assert cache.preferred('b') == '198.51.100.9'


def test_address_cache_does_not_overwrite_a_newer_external_same_host_value(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a': '203.0.113.1', 'b': '192.0.2.1'}), encoding='utf-8')
    cache = AddressCache(path)
    assert cache.preferred('a') == '203.0.113.1'
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('a', '198.51.100.1')
    monkeypatch.setattr(Path, 'replace', original_replace)
    AddressCache(path).remember('a', '198.51.100.9')
    cache.remember('c', '192.0.2.3')
    assert json.loads(path.read_text(encoding='utf-8')) == {
        'a': '198.51.100.9', 'b': '192.0.2.1', 'c': '192.0.2.3',
    }
    assert cache.preferred('a') == '198.51.100.9'


def test_address_cache_drops_dirty_values_when_disk_wins(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a': '203.0.113.1'}), encoding='utf-8')
    cache = AddressCache(path)
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('a', '203.0.113.2')
    monkeypatch.setattr(Path, 'replace', original_replace)
    AddressCache(path).remember('a', '203.0.113.9')
    assert cache.preferred('a') == '203.0.113.9'
    path.write_text('{}', encoding='utf-8')
    cache.flush()
    assert json.loads(path.read_text(encoding='utf-8')) == {}
    assert cache.preferred('a') is None


def test_address_cache_fresh_observation_wins_after_a_stale_load(tmp_path):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a.example': '203.0.113.1'}), encoding='utf-8')
    cache = AddressCache(path)
    assert cache.preferred('a.example') == '203.0.113.1'
    AddressCache(path).remember('a.example', '203.0.113.2')
    cache.remember('a.example', '203.0.113.3')
    assert json.loads(path.read_text(encoding='utf-8')) == {'a.example': '203.0.113.3'}
    assert cache.preferred('a.example') == '203.0.113.3'


def test_address_cache_fresh_observation_wins_after_a_failed_save(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a.example': '203.0.113.1'}), encoding='utf-8')
    cache = AddressCache(path)
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('a.example', '203.0.113.2')
    monkeypatch.setattr(Path, 'replace', original_replace)
    AddressCache(path).remember('a.example', '203.0.113.9')
    cache.remember('a.example', '203.0.113.3')
    assert json.loads(path.read_text(encoding='utf-8')) == {'a.example': '203.0.113.3'}
    assert cache.preferred('a.example') == '203.0.113.3'


def test_address_cache_recreates_a_deleted_file_with_pending_values(tmp_path):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    cache.remember('a.example', '203.0.113.1')
    cache.remember('a.example', '203.0.113.2', persist=False)
    path.unlink()
    cache.flush()
    assert json.loads(path.read_text(encoding='utf-8')) == {'a.example': '203.0.113.2'}
    assert cache.preferred('a.example') == '203.0.113.2'


def test_address_cache_persists_pending_hosts_on_a_same_address_retry(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    path.write_text(json.dumps({'a': '192.0.2.1', 'b': '192.0.2.2'}), encoding='utf-8')
    cache = AddressCache(path)
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('b', '192.0.2.3')
    monkeypatch.setattr(Path, 'replace', original_replace)
    cache.remember('a', '192.0.2.1')
    assert json.loads(path.read_text(encoding='utf-8')) == {'a': '192.0.2.1', 'b': '192.0.2.3'}


def test_address_cache_ignores_a_lock_that_disappears_before_inspection(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('stale', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    original_open = os.open

    def unavailable(name, *args, **kwargs):
        if str(name).endswith('.lock') and not args[0] & os.O_CREAT:
            raise FileNotFoundError
        return original_open(name, *args, **kwargs)

    monkeypatch.setattr(addresses_module.os, 'open', unavailable)
    assert not AddressCache(path)._remove_stale_lock(lock)


def test_address_cache_survives_an_uninspectable_lock_descriptor(tmp_path):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('lock', encoding='utf-8')
    descriptor = os.open(str(lock), os.O_RDWR)
    os.close(descriptor)
    AddressCache(path)._release_lock(descriptor, lock)
    assert lock.exists()


def test_address_cache_times_out_on_a_persistent_stale_lock_stat_error(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('stale', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    original_stat = Path.stat

    def broken_stat(self, *args, **kwargs):
        if self == lock:
            raise FileNotFoundError
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, 'stat', broken_stat)
    ticks = iter((0.0, 0.5, 2.0))
    sleeps = []
    monkeypatch.setattr(addresses_module.time, 'monotonic', lambda: next(ticks, 2.0))
    monkeypatch.setattr(addresses_module.time, 'sleep', sleeps.append)
    cache = AddressCache(path)
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    assert sleeps
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert lock.read_text(encoding='utf-8') == 'stale'


def test_address_cache_does_not_remove_a_new_lock_owner(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('new owner', encoding='utf-8')
    descriptor = os.open(str(lock), os.O_RDWR)
    original_stat = Path.stat

    def other_stat(self, *args, **kwargs):
        result = original_stat(self, *args, **kwargs)
        if self == lock:
            return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino + 1, st_mtime=result.st_mtime)
        return result

    monkeypatch.setattr(Path, 'stat', other_stat)
    AddressCache(path)._release_lock(descriptor, lock)
    monkeypatch.setattr(Path, 'stat', original_stat)
    assert lock.exists()


def test_address_cache_survives_a_missing_lock_path_on_release(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('lock', encoding='utf-8')
    descriptor = os.open(str(lock), os.O_RDWR)
    original_stat = Path.stat

    def missing_stat(self, *args, **kwargs):
        if self == lock:
            raise FileNotFoundError
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, 'stat', missing_stat)
    AddressCache(path)._release_lock(descriptor, lock)
    monkeypatch.setattr(Path, 'stat', original_stat)
    assert lock.exists()


def test_address_cache_survives_a_lock_close_error(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('lock', encoding='utf-8')
    descriptor = os.open(str(lock), os.O_RDWR)
    original_close = os.close
    closed = []

    def failing_close(value):
        original_close(value)
        closed.append(value)
        raise OSError('close failed')

    monkeypatch.setattr(addresses_module.os, 'close', failing_close)
    AddressCache(path)._release_lock(descriptor, lock)
    monkeypatch.setattr(addresses_module.os, 'close', original_close)
    assert closed == [descriptor]
    assert not lock.exists()


def test_address_cache_does_not_break_a_replaced_stale_lock(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('stale', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    original_stat = Path.stat
    calls = []

    def replaced_stat(self, *args, **kwargs):
        result = original_stat(self, *args, **kwargs)
        if self == lock:
            calls.append(result)
            if len(calls) >= 2:
                return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino + 1, st_mtime=result.st_mtime)
        return result

    monkeypatch.setattr(Path, 'stat', replaced_stat)
    ticks = iter((0.0, 2.0))
    monkeypatch.setattr(addresses_module.time, 'monotonic', lambda: next(ticks, 2.0))
    AddressCache(path).remember(TEST_HOST, ALIVE_ADDRESS)
    monkeypatch.setattr(Path, 'stat', original_stat)
    assert lock.exists()


def test_address_cache_ignores_stale_lock_inspection_errors(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('stale', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    cache = AddressCache(path)
    original_fstat = os.fstat

    monkeypatch.setattr(addresses_module.os, 'fstat', lambda _descriptor: (_ for _ in ()).throw(OSError('fstat failed')))
    assert not cache._remove_stale_lock(lock)
    monkeypatch.setattr(addresses_module.os, 'fstat', original_fstat)

    def different_stat(descriptor):
        result = original_fstat(descriptor)
        return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino + 1, st_mtime=result.st_mtime)

    monkeypatch.setattr(addresses_module.os, 'fstat', different_stat)
    assert not cache._remove_stale_lock(lock)
    monkeypatch.setattr(addresses_module.os, 'fstat', original_fstat)

    original_stat = Path.stat
    calls = []

    def failing_latest_stat(self, *args, **kwargs):
        result = original_stat(self, *args, **kwargs)
        if self == lock:
            calls.append(1)
            if len(calls) >= 2:
                raise OSError('stat failed')
        return result

    monkeypatch.setattr(Path, 'stat', failing_latest_stat)
    assert not cache._remove_stale_lock(lock)
    monkeypatch.setattr(Path, 'stat', original_stat)
    assert lock.exists()


def test_address_cache_does_not_break_a_lock_refreshed_during_inspection(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    lock = path.with_name(path.name + '.lock')
    lock.write_text('stale', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    original_fstat = os.fstat

    def fresh_fstat(descriptor):
        result = original_fstat(descriptor)
        return SimpleNamespace(st_dev=result.st_dev, st_ino=result.st_ino, st_mtime=time.time())

    monkeypatch.setattr(addresses_module.os, 'fstat', fresh_fstat)
    assert not AddressCache(path)._remove_stale_lock(lock)
    monkeypatch.setattr(addresses_module.os, 'fstat', original_fstat)
    assert lock.exists()


def test_address_cache_replaces_its_process_after_a_fork(monkeypatch):
    cache = AddressCache()
    cache._lock.acquire()
    original_pid = os.getpid()
    monkeypatch.setattr(addresses_module.os, 'getpid', lambda: original_pid + 1)
    assert cache.preferred(TEST_HOST) is None
    lock = cache._lock
    assert cache.preferred(TEST_HOST) is None
    assert cache._lock is lock
    assert lock.acquire(blocking=False)
    lock.release()


def test_api_replaces_the_inherited_cookie_jar_after_a_fork(monkeypatch):
    api = API(Settings(api_url='http://api.mutacomp.test/v1'), 'token', cache=AddressCache())
    old_cookies = api._client.cookies
    original_transport = api._client._transport
    old_cookies.jar._cookies_lock.acquire()
    try:
        original_pid = os.getpid()
        monkeypatch.setattr(api_module.os, 'getpid', lambda: original_pid + 1)
        api._client._transport = httpx.MockTransport(lambda _request: httpx.Response(200))
        api.request('GET', 'test', body='skip')
        assert api._client.cookies is not old_cookies
        lock = api._client.cookies.jar._cookies_lock
        assert lock.acquire(blocking=False)
        lock.release()
        cookies = api._client.cookies
        api.request('GET', 'test', body='skip')
        assert api._client.cookies is cookies
    finally:
        api._client._transport = original_transport
        old_cookies.jar._cookies_lock.release()
        api.close()


def test_transport_replaces_its_process_after_a_fork(tmp_path, monkeypatch):
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: records(80))
    transport._lock.acquire()
    transport._transports['old'] = FakeTransport(None, [], 'old')
    transport._active_transports['old'] = {object()}
    transport._evict_transports.add('old')
    transport._failed.add((TEST_HOST, 'old'))
    transport._resolved[(TEST_HOST, 80)] = records(80)
    transport._resolved[('stale.example', 80)] = records(81)
    original_pid = os.getpid()
    monkeypatch.setattr(addresses_module.os, 'getpid', lambda: original_pid + 1)
    assert [record[4][0] for record in transport._ordered(TEST_HOST, 80)] == [ALIVE_ADDRESS]
    assert transport._transports == {}
    assert transport._active_transports == {}
    assert transport._evict_transports == set()
    assert transport._failed == set()
    assert ('stale.example', 80) not in transport._resolved
    lock = transport._lock
    assert [record[4][0] for record in transport._ordered(TEST_HOST, 80)] == [ALIVE_ADDRESS]
    assert transport._lock is lock
    assert transport._lock.acquire(blocking=False)
    transport._lock.release()
    transport.close()


def test_address_cache_replaces_its_process_before_remember(monkeypatch):
    cache = AddressCache()
    cache._lock.acquire()
    old_lock = cache._lock
    original_pid = os.getpid()
    monkeypatch.setattr(addresses_module.os, 'getpid', lambda: original_pid + 1)
    cache.remember(TEST_HOST, ALIVE_ADDRESS, persist=False)
    assert cache._lock is not old_lock
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS


def test_address_cache_replaces_its_process_before_the_first_flush(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    original_replace = Path.replace
    monkeypatch.setattr(Path, 'replace', lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError('read only')))
    cache.remember('a.example', '192.0.2.1')
    monkeypatch.setattr(Path, 'replace', original_replace)
    cache._lock.acquire()
    old_lock = cache._lock
    original_pid = os.getpid()
    monkeypatch.setattr(addresses_module.os, 'getpid', lambda: original_pid + 1)
    cache.flush()
    assert cache._lock is not old_lock
    assert json.loads(path.read_text(encoding='utf-8')) == {'a.example': '192.0.2.1'}


def test_transport_replaces_its_process_before_the_first_close(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    transport._transports['old'] = FakeTransport(None, [], 'old')
    transport._active_transports['old'] = {object()}
    transport._evict_transports.add('old')
    transport._failed.add((TEST_HOST, 'old'))
    transport._resolved[(TEST_HOST, 80)] = records(80)
    transport._lock.acquire()
    old_lock = transport._lock
    original_pid = os.getpid()
    monkeypatch.setattr(addresses_module.os, 'getpid', lambda: original_pid + 1)
    transport.close()
    assert transport._lock is not old_lock
    assert transport._transports == {}
    assert transport._active_transports == {}
    assert transport._evict_transports == set()
    assert transport._failed == set()
    assert transport._resolved == {}


def test_transport_closes_inherited_pool_sockets_after_a_fork(tmp_path, monkeypatch):
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: records(80))
    closed = []

    class Stream:
        def close(self):
            closed.append('closed')

    class Connection:
        _network_stream = Stream()

    class NestedConnection:
        _connection = Connection()

    class EmptyConnection:
        _network_stream = None

    class Pool:
        @property
        def connections(self):
            return [Connection(), NestedConnection(), EmptyConnection()]

    inherited = FakeTransport(None, [], 'inherited')
    inherited._pool = Pool()
    transport._transports['inherited'] = inherited
    transport._lock.acquire()
    original_pid = os.getpid()
    monkeypatch.setattr(addresses_module.os, 'getpid', lambda: original_pid + 1)
    transport._ensure_process()
    assert closed == ['closed', 'closed']
    assert transport._transports == {}


def test_address_cache_handles_lock_and_parent_failures(tmp_path, monkeypatch):
    blocked_parent = tmp_path / 'blocked'
    blocked_parent.write_text('not a directory', encoding='utf-8')
    blocked = AddressCache(blocked_parent / 'addresses.json')
    blocked.remember(TEST_HOST, ALIVE_ADDRESS)
    assert blocked.preferred(TEST_HOST) == ALIVE_ADDRESS

    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    original_open = os.open

    def broken_open(name, *args, **kwargs):
        if str(name).endswith('.lock'):
            raise OSError('lock unavailable')
        return original_open(name, *args, **kwargs)

    monkeypatch.setattr(addresses_module.os, 'open', broken_open)
    cache.remember(TEST_HOST, ALIVE_ADDRESS)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    monkeypatch.setattr(addresses_module.os, 'open', original_open)

    lock = path.with_name(path.name + '.lock')
    lock.write_text('live', encoding='utf-8')
    old = time.time() - 10
    os.utime(lock, (old, old))
    original_stat = Path.stat

    def broken_stat(self, *args, **kwargs):
        if self == lock:
            lock.unlink()
            raise FileNotFoundError
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, 'stat', broken_stat)
    ticks = iter((0.0, 2.0))
    monkeypatch.setattr(addresses_module.time, 'monotonic', lambda: next(ticks, 2.0))
    cache.remember('other', DEAD_ADDRESS)
    assert cache.preferred('other') == DEAD_ADDRESS
    monkeypatch.setattr(Path, 'stat', original_stat)
    assert not lock.exists()


def test_address_cache_serializes_concurrent_processes(tmp_path):
    path = tmp_path / 'addresses.json'
    start = tmp_path / 'start'
    release = tmp_path / 'release'
    started = [tmp_path / 'started-one', tmp_path / 'started-two']
    ready = [tmp_path / 'ready-one', tmp_path / 'ready-two']
    contended = [tmp_path / 'contended-one', tmp_path / 'contended-two']
    code = (
        "import json, sys, time\n"
        "from pathlib import Path\n"
        "from mutacomp.addresses import AddressCache\n"
        "original_save = AddressCache._save\n"
        "original_remove = AddressCache._remove_stale_lock\n"
        "def slow(self, path, values):\n"
        "    Path(sys.argv[4]).write_text('ready')\n"
        "    while not Path(sys.argv[3]).exists(): time.sleep(0.01)\n"
        "    return original_save(self, path, values)\n"
        "def contended(self, lock_path):\n"
        "    Path(sys.argv[5]).write_text('contended')\n"
        "    return original_remove(self, lock_path)\n"
        "AddressCache._save = slow\n"
        "AddressCache._remove_stale_lock = contended\n"
        "Path(sys.argv[6]).write_text('started')\n"
        "while not Path(sys.argv[2]).exists(): time.sleep(0.01)\n"
        "cache = AddressCache(Path(sys.argv[1]))\n"
        "deadline = time.monotonic() + 20\n"
        "while True:\n"
        "    cache.remember(sys.argv[7], sys.argv[8])\n"
        "    try:\n"
        "        stored = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))\n"
        "    except (OSError, ValueError):\n"
        "        stored = None\n"
        "    if isinstance(stored, dict) and stored.get(sys.argv[7]) == sys.argv[8]:\n"
        "        break\n"
        "    if time.monotonic() >= deadline:\n"
        "        raise SystemExit(1)\n"
        "    time.sleep(0.01)\n"
    )
    root = Path(__file__).resolve().parents[2]
    processes = [
        subprocess.Popen(
            [
                sys.executable, '-c', code, str(path), str(start), str(release),
                str(ready_path), str(contended_path), str(started_path), host, address,
            ],
            env={**os.environ, 'PYTHONPATH': str(root)},
        )
        for started_path, ready_path, contended_path, host, address in zip(
            started, ready, contended, ('one.example', 'two.example'), ('192.0.2.1', '192.0.2.2'),
        )
    ]
    try:
        deadline = time.perf_counter() + 30
        while not all(item.exists() for item in started) and time.perf_counter() < deadline:
            time.sleep(0.01)
        assert all(item.exists() for item in started)
        start.write_text('go', encoding='utf-8')
        deadline = time.perf_counter() + 15
        while (not any(item.exists() for item in ready) or not any(item.exists() for item in contended)) and time.perf_counter() < deadline:
            time.sleep(0.01)
        assert any(item.exists() for item in ready)
        assert any(item.exists() for item in contended)
        assert sum(item.exists() for item in ready) == 1
    finally:
        release.write_text('go', encoding='utf-8')
        for process in processes:
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    assert [process.returncode for process in processes] == [0, 0]
    content = json.loads(path.read_text(encoding='utf-8'))
    assert content == {'one.example': '192.0.2.1', 'two.example': '192.0.2.2'}


def test_address_cache_is_visible_to_a_new_process(tmp_path):
    path = tmp_path / 'addresses.json'
    AddressCache(path).remember(TEST_HOST, '203.0.113.9')
    root = Path(__file__).resolve().parents[2]
    code = (
        'from pathlib import Path; '
        'from mutacomp.addresses import AddressCache; '
        f'print(AddressCache(Path({str(path)!r})).preferred({TEST_HOST!r}))'
    )
    result = subprocess.run(
        [sys.executable, '-c', code], capture_output=True, text=True, check=True,
        env={**os.environ, 'PYTHONPATH': str(root)},
    )
    assert result.stdout.strip() == '203.0.113.9'


@pytest.mark.parametrize('failure', [RuntimeError('home is unavailable'), KeyError('no passwd entry'), OSError('home failure')])
def test_default_cache_path_falls_back_to_memory_without_a_home(failure, monkeypatch):
    def no_home():
        raise failure

    monkeypatch.setattr(addresses_module.Path, 'home', staticmethod(no_home))
    assert default_cache_path() is None


def test_default_cache_path_requires_an_absolute_home(monkeypatch):
    monkeypatch.setattr(addresses_module.Path, 'home', staticmethod(lambda: Path()))
    assert default_cache_path() is None


def test_default_cache_path_uses_the_home_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(addresses_module.Path, 'home', staticmethod(lambda: tmp_path))
    assert default_cache_path() == tmp_path / '.cache' / 'mutacomp' / 'addresses.json'


def test_default_cache_import_survives_home_failure():
    root = Path(__file__).resolve().parents[2]
    code = (
        "import pathlib\n"
        "def fail(): raise RuntimeError('no home')\n"
        "pathlib.Path.home = staticmethod(fail)\n"
        "import mutacomp.addresses as addresses\n"
        "assert addresses._default_cache.path is None\n"
    )
    subprocess.run([sys.executable, '-c', code], check=True, env={**os.environ, 'PYTHONPATH': str(root)})


def test_deadline_stream_bounds_reads_and_delegates(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(addresses_module.time, 'perf_counter', lambda: clock[0])
    calls = []

    class Inner:
        def read(self, max_bytes, timeout=None):
            calls.append(('read', max_bytes, timeout))
            return b'data'

        def write(self, buffer, timeout=None):
            calls.append(('write', buffer, timeout))

        def close(self):
            calls.append(('close',))

        def start_tls(self, _ssl_context, server_hostname=None, timeout=None):
            calls.append(('start_tls', server_hostname, timeout))
            return Inner()

        def get_extra_info(self, info):
            return info

    inner = Inner()
    stream = addresses_module._DeadlineStream(inner)
    assert stream.read(4, 5.0) == b'data'
    assert calls[-1] == ('read', 4, 5.0)
    stream.deadline = 2.0
    clock[0] = 0.5
    assert stream.read(4, 5.0) == b'data'
    assert calls[-1] == ('read', 4, 1.5)
    assert stream.read(4, None) == b'data'
    assert calls[-1] == ('read', 4, 1.5)
    clock[0] = 2.0
    with pytest.raises(httpcore.ReadTimeout):
        stream.read(4, 5.0)
    stream.deadline = None
    stream.write(b'payload', 1.0)
    assert ('write', b'payload', 1.0) in calls
    assert stream.get_extra_info('socket') == 'socket'
    wrapped = stream.start_tls(ssl.create_default_context(), 'api.mutacomp.test', 1.0)
    assert isinstance(wrapped, addresses_module._DeadlineStream)
    assert calls[-1] == ('start_tls', 'api.mutacomp.test', 1.0)
    stream.close()
    assert ('close',) in calls


def test_deadline_stream_bounds_header_reads_after_the_request_write(monkeypatch):
    clock = [10.0]
    monkeypatch.setattr(addresses_module.time, 'perf_counter', lambda: clock[0])
    calls = []

    class Inner:
        def write(self, buffer, timeout=None):
            calls.append(('write', buffer, timeout))

        def read(self, max_bytes, timeout=None):
            calls.append(('read', max_bytes, timeout))
            return b'header'

    stream = addresses_module._DeadlineStream(Inner())
    stream.write(b'GET / HTTP/1.1\r\n\r\n', 1.0)
    clock[0] = 10.8
    stream.write(b'body-part', 1.0)
    clock[0] = 11.0
    assert stream.read(4, 1.0) == b'header'
    assert calls[-1] == ('read', 4, pytest.approx(0.8))
    clock[0] = 11.8
    with pytest.raises(httpcore.ReadTimeout):
        stream.read(4, 1.0)
    stream.clear()
    assert stream.deadline is None
    assert stream.request_written_at is None


def test_response_body_budget_covers_raw_decoder_and_framing(tmp_path, slow_header_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(slow_header_server.port)
    started = time.perf_counter()
    with pytest.raises(ServerUnavailableError):
        check(slow_header_server.port, resolver, cache, request_timeout=0.2)
    assert time.perf_counter() - started < 1.5
    assert cache.preferred(TEST_HOST) is None


def test_response_deadline_stream_resolves_real_wrapper_chain():
    deadline = addresses_module._DeadlineStream(SimpleNamespace())
    chain = SimpleNamespace(
        _httpcore_stream=SimpleNamespace(
            _stream=SimpleNamespace(
                _connection=SimpleNamespace(_network_stream=deadline),
            ),
        ),
    )
    assert addresses_module._response_deadline_stream(SimpleNamespace(stream=chain)) is deadline
    assert addresses_module._response_deadline_stream(SimpleNamespace(stream=deadline)) is deadline
    assert addresses_module._response_deadline_stream(SimpleNamespace(stream=SimpleNamespace())) is None


def test_body_budget_is_rearmed_after_slow_headers(tmp_path, delayed_headers_body_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(delayed_headers_body_server.port)
    check(delayed_headers_body_server.port, resolver, cache, request_timeout=2.0)
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS


def test_response_header_budget_is_absolute(tmp_path, slow_headers_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    resolver = lambda _host, _port: records(slow_headers_server.port)
    started = time.perf_counter()
    with pytest.raises(ServerUnavailableError):
        check(slow_headers_server.port, resolver, cache, request_timeout=0.2)
    assert time.perf_counter() - started < 1.2
    assert cache.preferred(TEST_HOST) is None


def test_result_stream_releases_deadline_and_transport_on_close():
    class Recording(httpx.SyncByteStream):
        def __init__(self):
            self.closed = 0

        def __iter__(self):
            yield b'{}'

        def close(self):
            self.closed += 1

    deadline = addresses_module._DeadlineStream(SimpleNamespace())
    deadline.deadline = 123.0
    released = []
    recording = Recording()
    stream = addresses_module._ResultStream(
        recording, None, deadline_stream=deadline,
        release_transport=lambda: released.append(True),
    )
    assert list(stream) == [b'{}']
    stream.close()
    stream.close()
    assert recording.closed >= 1
    assert deadline.deadline is None
    assert released == [True]

    unread_deadline = addresses_module._DeadlineStream(SimpleNamespace())
    unread_deadline.deadline = 456.0
    unread_released = []
    unread_recording = Recording()
    unread = addresses_module._ResultStream(
        unread_recording, None, deadline_stream=unread_deadline,
        release_transport=lambda: unread_released.append(True),
    )
    unread.close()
    assert unread_recording.closed == 1
    assert unread_deadline.deadline is None
    assert unread_released == [True]


def test_result_stream_releases_resources_when_close_raises():
    class RaisingClose(httpx.SyncByteStream):
        def close(self):
            raise RuntimeError('close failed')

    deadline = addresses_module._DeadlineStream(SimpleNamespace())
    deadline.deadline = 123.0
    events = []
    stream = addresses_module._ResultStream(
        RaisingClose(), lambda answered: events.append(('finish', answered)),
        deadline_stream=deadline,
        release_transport=lambda: events.append(('release',)),
    )
    with pytest.raises(RuntimeError, match='close failed'):
        stream.close()
    assert deadline.deadline is None
    assert events == [('release',), ('finish', False)]


def test_result_stream_clears_deadline_before_returning_connection_to_pool():
    deadline = addresses_module._DeadlineStream(SimpleNamespace())

    class ReusingStream(httpx.SyncByteStream):
        def __iter__(self):
            yield b'{}'

        def close(self):
            deadline.deadline = 200.0
            deadline.request_written_at = 201.0

    stream = addresses_module._ResultStream(ReusingStream(), None, deadline_stream=deadline)
    deadline.deadline = 100.0
    deadline.request_written_at = 101.0
    stream.close()
    assert deadline.deadline == 200.0
    assert deadline.request_written_at == 201.0


def test_result_stream_releases_resources_after_a_body_error():
    closed = []
    events = []

    class Broken(httpx.SyncByteStream):
        def __iter__(self):
            raise httpx.ReadError('lost body')

        def close(self):
            closed.append(True)
            raise RuntimeError('close failed')

    deadline = addresses_module._DeadlineStream(SimpleNamespace())
    deadline.deadline = 123.0
    stream = addresses_module._ResultStream(
        Broken(), lambda answered: events.append(('finish', answered)),
        deadline_stream=deadline,
        release_transport=lambda: events.append(('release',)),
    )
    with pytest.raises(httpx.ReadError):
        list(stream)
    assert closed == [True]
    assert deadline.deadline is None
    assert events == [('release',), ('finish', False)]


def test_transport_rearms_a_preserved_retryable_response_deadline(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(None, attempts, '192.0.2.1', status=503),
        '192.0.2.2': FakeTransport(httpx.ConnectTimeout('headers stalled'), attempts, '192.0.2.2'),
    }))
    deadline = addresses_module._DeadlineStream(SimpleNamespace())
    monkeypatch.setattr(addresses_module, '_response_deadline_stream', lambda _response: deadline)
    ticks = iter((0.0, 1.0, 2.0, 3.0))
    monkeypatch.setattr(addresses_module.time, 'perf_counter', lambda: next(ticks, 3.0))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1', extensions={'timeout': {'read': 1.0}})
    response = transport.handle_request(request)
    assert response.status_code == 503
    assert deadline.deadline == 4.0
    assert response.read() == b'{}'
    assert transport._active_transports == {}
    transport.close()


def test_transport_closes_response_when_post_header_inspection_fails(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    first = FakeTransport(None, attempts, '127.0.0.1')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'127.0.0.1': first}))
    monkeypatch.setattr(addresses_module, '_response_deadline_stream', lambda _response: (_ for _ in ()).throw(RuntimeError('inspection failed')))
    with pytest.raises(RuntimeError, match='inspection failed'):
        transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert first.responses[0].is_closed
    assert transport._active_transports == {}
    transport.close()


def test_transport_closes_wrapped_response_when_extension_setup_fails(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []

    class ExplodingExtensions(dict):
        def __setitem__(self, _key, _value):
            raise RuntimeError('extension setup failed')

    class ExtensionFailTransport(FakeTransport):
        def handle_request(self, _request):
            self.attempts.append(self.name)
            response = httpx.Response(200, stream=httpx.ByteStream(b'{}'))
            response.extensions = ExplodingExtensions()
            self.responses.append(response)
            return response

    first = ExtensionFailTransport(None, attempts, '127.0.0.1')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'127.0.0.1': first}))
    released = []
    original_release = transport._release_transport
    monkeypatch.setattr(transport, '_release_transport', lambda key: (released.append(key), original_release(key)))
    key = transport._transport_key(TEST_HOST, records(80)[0])
    with pytest.raises(RuntimeError, match='extension setup failed'):
        transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert first.responses[0].is_closed
    assert transport._active_transports == {}
    assert [slot[0] for slot in released] == [key]
    transport.close()


def test_address_backend_connects_and_supports_local_options():
    listener = socket.socket()
    listener.bind((ALIVE_ADDRESS, 0))
    listener.listen()
    port = listener.getsockname()[1]
    record = records(port)[0]
    try:
        stream = AddressBackend(record).connect_tcp(
            TEST_HOST, port, timeout=None, local_address=ALIVE_ADDRESS,
            socket_options=[(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)],
        )
        stream.close()
    finally:
        listener.close()


def test_address_backend_applies_timeout_binding_and_socket_options(monkeypatch):
    calls = []

    class RecordingSocket:
        def __init__(self, family, socktype, protocol):
            calls.append(('socket', family, socktype, protocol))

        def settimeout(self, value):
            calls.append(('timeout', value))

        def bind(self, address):
            calls.append(('bind', address))

        def connect(self, address):
            calls.append(('connect', address))

        def setsockopt(self, *args):
            calls.append(('option', *args))

        def close(self):
            calls.append(('close',))

    monkeypatch.setattr(addresses_module.socket, 'socket', RecordingSocket)
    stream = AddressBackend(records(80)[0]).connect_tcp(
        TEST_HOST, 80, timeout=1.5, local_address=ALIVE_ADDRESS,
        socket_options=[(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)],
    )
    stream.close()
    assert ('timeout', 1.5) in calls
    assert ('bind', (ALIVE_ADDRESS, 0)) in calls
    assert ('connect', (ALIVE_ADDRESS, 80)) in calls
    assert ('option', socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in calls
    assert ('option', socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) in calls
    assert ('close',) in calls


@pytest.mark.parametrize(('failure', 'expected', 'message'), [
    (socket.timeout('timed out'), httpcore.ConnectTimeout, 'timed out'),
    (OSError('connection refused'), httpcore.ConnectError, 'refused'),
])
def test_address_backend_maps_socket_failures(failure, expected, message, monkeypatch):
    closed = []

    class FailingSocket:
        def __init__(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def bind(self, _address):
            pass

        def connect(self, _address):
            raise failure

        def setsockopt(self, *_args):
            pass

        def close(self):
            closed.append(True)

    monkeypatch.setattr(addresses_module.socket, 'socket', FailingSocket)
    with pytest.raises(expected, match=message):
        AddressBackend(records(80)[0]).connect_tcp(TEST_HOST, 80, timeout=1)
    assert closed == [True]


def test_address_backend_closes_a_socket_after_an_unexpected_error(monkeypatch):
    closed = []

    class FailingSocket:
        def __init__(self, *_args):
            pass

        def settimeout(self, _timeout):
            pass

        def connect(self, _address):
            raise RuntimeError('interrupted')

        def close(self):
            closed.append(True)

    monkeypatch.setattr(addresses_module.socket, 'socket', FailingSocket)
    with pytest.raises(RuntimeError, match='interrupted'):
        AddressBackend(records(80)[0]).connect_tcp(TEST_HOST, 80, timeout=1)
    assert closed == [True]


def test_interrupted_socket_registration_closes_descriptor(monkeypatch):
    """Retain a registration error before the new socket enters the pool.

    Interrupt after inserting the weak reference. A traceback keeps the
    socket object alive, so only explicit cleanup can close the descriptor.
    """
    sockets = []
    register = addresses_module._sockets.add

    def interrupt(sock):
        register(sock)
        sockets.append(sock)
        raise KeyboardInterrupt

    monkeypatch.setattr(addresses_module._sockets, 'add', interrupt)
    try:
        with pytest.raises(KeyboardInterrupt) as caught:
            AddressBackend(records(80)[0]).connect_tcp(TEST_HOST, 80)
        assert caught.value.__traceback__ is not None
        assert sockets[0].fileno() == -1
    finally:
        sockets[0].close()


def test_address_backend_maps_socket_creation_failure(monkeypatch):
    def broken_socket(*_args):
        raise OSError(97, 'address family not supported')

    monkeypatch.setattr(addresses_module.socket, 'socket', broken_socket)
    with pytest.raises(httpcore.ConnectError, match='address family not supported'):
        AddressBackend(records(80)[0]).connect_tcp(TEST_HOST, 80, timeout=1)


def test_transport_marks_a_partially_read_body_as_failed(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': FakeTransport(None, attempts, '127.0.0.1'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    chunks = response.iter_bytes()
    assert next(chunks) == b'{}'
    response.close()
    assert transport._failed == {(TEST_HOST, repr(('127.0.0.1', 80)))}
    assert cache.preferred(TEST_HOST) is None
    transport.close()


def test_transport_does_not_cache_an_unread_response_with_required_body(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': FakeTransport(None, attempts, '127.0.0.1'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    response.close()
    response.close()
    assert transport._failed == {(TEST_HOST, repr(('127.0.0.1', 80)))}
    assert cache.preferred(TEST_HOST) is None
    transport.close()


def test_transport_caches_an_unread_response_when_its_body_is_skipped(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': FakeTransport(None, attempts, '127.0.0.1'),
    }))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1')
    request.extensions[addresses_module.SKIP_BODY_EXTENSION] = True
    response = transport.handle_request(request)
    response.close()
    response.close()
    assert transport._failed == set()
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    transport.close()


def test_acquisition_registers_before_a_concurrent_dns_refresh(tmp_path, monkeypatch):
    """Run DNS eviction at the first unlock after choosing a pool.

    The request must already own the pool at that point. Its final release
    must close the stale pool exactly once without creating a replacement.
    """
    first, second = records(80, 81)
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda *_: [second])
    slot = (transport._transport_key(TEST_HOST, first), object())
    lock = transport._lock
    closed = []
    create = transport._create_transport

    def track(record):
        pool = create(record)
        close = pool.close
        monkeypatch.setattr(pool, 'close', lambda: (closed.append(pool), close()))
        return pool

    class RefreshOnUnlock:
        def __enter__(self):
            lock.acquire()

        def __exit__(self, *_):
            lock.release()
            transport._lock = lock
            transport._resolve(TEST_HOST, 80)

    monkeypatch.setattr(transport, '_create_transport', track)
    transport._lock = RefreshOnUnlock()
    with closing(transport):
        pool = transport._acquire_transport(first, slot)
        assert not closed
        assert transport._transports[slot[0]] is pool
        transport._release_transport(slot)
        assert closed == [pool]
        assert not transport._active_transports
        assert not transport._transports


def idle_pool(transport, record, host):
    """Warm an address pool without leaving a request registered."""
    slot = (transport._transport_key(host, record), object())
    pool = transport._acquire_transport(record, slot)
    transport._release_transport(slot)
    return pool


def test_transport_reuses_and_closes_per_address_pools(tmp_path, monkeypatch):
    """Reuse an idle pool only for the same address and close it once on shutdown."""
    first = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: [first, second])
    transport._resolve(TEST_HOST, 80)
    pool = idle_pool(transport, first, TEST_HOST)
    assert idle_pool(transport, first, TEST_HOST) is pool
    assert idle_pool(transport, second, TEST_HOST) is not pool
    closed = []
    original_close = pool.close
    monkeypatch.setattr(pool, 'close', lambda: (closed.append(pool), original_close()))
    transport.close()
    assert closed == [pool]
    assert transport._transports == {}
    assert transport._resolved == {}
    transport.close()


def test_transport_evicts_removed_address_pools_and_defers_active_ones(tmp_path, monkeypatch):
    """Duplicate release of an interrupted request cannot evict another active user's pool."""
    first = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    current = [first]
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: list(current))
    transport._resolve(TEST_HOST, 80)
    first_pool = idle_pool(transport, first, TEST_HOST)
    other_pool = idle_pool(transport, first, 'other.example')
    first_key = transport._transport_key(TEST_HOST, first)
    closed = []
    original_first_close = first_pool.close
    monkeypatch.setattr(first_pool, 'close', lambda: (closed.append(first_key), original_first_close()))
    transport._resolve(TEST_HOST, 80)

    one, two = object(), object()
    transport._active_transports[first_key] = {one, two}
    current[:] = [second]
    transport._resolve(TEST_HOST, 80)
    assert first_key in transport._transports
    assert not closed
    transport._release_transport((first_key, one))
    transport._release_transport((first_key, one))
    assert first_key in transport._transports
    transport._release_transport((first_key, two))
    assert first_key not in transport._transports
    assert closed == [first_key]

    second_pool = idle_pool(transport, second, TEST_HOST)
    second_key = transport._transport_key(TEST_HOST, second)
    original_second_close = second_pool.close
    monkeypatch.setattr(second_pool, 'close', lambda: (closed.append(second_key), original_second_close()))
    current[:] = [first]
    transport._resolve(TEST_HOST, 80)
    assert second_key not in transport._transports
    assert closed == [first_key, second_key]
    assert other_pool in transport._transports.values()
    transport.close()


def test_transport_demotes_failed_addresses_and_retries_them_as_fallback(tmp_path):
    first = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: [first, second])
    transport._failed.add((TEST_HOST, address_key(first)))
    assert [record[4][0] for record in transport._ordered(TEST_HOST, 80)] == ['192.0.2.2', '192.0.2.1']
    transport._failed.add((TEST_HOST, address_key(second)))
    assert [record[4][0] for record in transport._ordered(TEST_HOST, 80)] == ['192.0.2.1', '192.0.2.2']
    transport.close()


@pytest.mark.parametrize('failure', [
    httpx.ConnectError('refused'), httpx.ConnectTimeout('timed out'), httpx.PoolTimeout('pool timed out'),
])
def test_transport_reduces_connect_budget_after_an_unsent_failure(failure, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(failure, attempts, '192.0.2.1')
    second = FakeTransport(None, attempts, '192.0.2.2')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'192.0.2.1': first, '192.0.2.2': second}))
    ticks = iter((0.0, 0.1, 0.1))
    monkeypatch.setattr(addresses_module.time, 'perf_counter', lambda: next(ticks, 0.1))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1', extensions={'timeout': {'connect': 1.0}})
    response = transport.handle_request(request)
    assert response.read() == b'{}'
    assert first.connect_timeouts == [pytest.approx(0.5)]
    assert second.connect_timeouts == [pytest.approx(0.9)]
    assert request.extensions['timeout'] == {'connect': 1.0}
    assert transport._active_transports == {}
    transport.close()


@pytest.mark.parametrize('failure', ['raise', 'empty'])
def test_transport_reuses_resolved_addresses_when_dns_temporarily_fails(failure, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    calls = []

    first_record = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second_record = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    cache.remember(TEST_HOST, '192.0.2.2')

    def resolver(_host, _port):
        calls.append(1)
        if len(calls) > 1:
            if failure == 'raise':
                raise socket.gaierror('temporary DNS failure')
            return []
        return [first_record, second_record]

    transport = AddressTransport(cache, resolver)
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(httpx.ConnectError('refused'), attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    first = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert first.read() == b'{}'
    second = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert second.read() == b'{}'
    assert attempts == ['192.0.2.2', '192.0.2.2']
    transport.close()


def test_transport_verifies_tls_and_fails_over_after_a_handshake_error(tmp_path, monkeypatch, reset_server, tls_server):
    client_context = ssl.create_default_context(cafile=str(CERTIFICATE))
    original = httpx.HTTPTransport

    class TLSHTTPTransport(original):
        def __init__(self, *args, **kwargs):
            kwargs['verify'] = client_context
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(addresses_module.httpx, 'HTTPTransport', TLSHTTPTransport)
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, reset_server.port)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, tls_server.port)),
    ])
    response = transport.handle_request(httpx.Request('GET', f'https://{TEST_HOST}:{tls_server.port}/v1'))
    assert response.read() == b'{}'
    assert reset_server.connections == 1
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS

    with pytest.raises(httpx.ConnectError, match='certificate'):
        transport.handle_request(httpx.Request('GET', f'https://wrong.mutacomp.test:{tls_server.port}/v1'))
    transport.close()


class FakeTransport:
    def __init__(self, outcome, attempts, name, status=200):
        self.outcome = outcome
        self.attempts = attempts
        self.name = name
        self.status = status
        self.closed = False
        self.connect_timeouts = []
        self.responses = []

    def handle_request(self, request):
        self.attempts.append(self.name)
        self.connect_timeouts.append(request.extensions.get('timeout', {}).get('connect'))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        response = httpx.Response(self.status, stream=httpx.ByteStream(b'{}'))
        self.responses.append(response)
        return response

    def close(self):
        self.closed = True


def fake_transport(addresses: Dict[str, FakeTransport]):
    def select(record):
        return addresses[record[4][0]]
    return select


class OneShotStream(httpx.SyncByteStream):
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.consumed = False

    def __iter__(self):
        if self.consumed:
            raise RuntimeError('request body was consumed')
        self.consumed = True
        yield self.body


class BodyTransport(FakeTransport):
    def __init__(self, outcome, attempts, name, bodies, status=200):
        super().__init__(outcome, attempts, name, status)
        self.bodies = bodies

    def handle_request(self, request):
        self.bodies.append(b''.join(request.stream))
        return super().handle_request(request)


def test_transport_replays_a_safe_request_body_after_a_retryable_response(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    bodies: List[bytes] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': BodyTransport(None, attempts, '192.0.2.1', bodies, status=503),
        '192.0.2.2': BodyTransport(None, attempts, '192.0.2.2', bodies),
    }))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1', stream=OneShotStream(b'body'))
    response = transport.handle_request(request)
    assert response.read() == b'{}'
    assert bodies == [b'body', b'body']
    transport.close()


def test_transport_uses_the_cached_address_first(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    cache.remember(TEST_HOST, '192.0.2.2')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(httpx.ConnectError('refused'), attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.2']
    assert cache.preferred(TEST_HOST) == '192.0.2.2'
    transport.close()


@pytest.mark.parametrize('status', [200, 201, 202, 204, 299])
def test_transport_caches_every_2xx_status(status, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(None, attempts, '192.0.2.1', status=status),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    response.read()
    assert attempts == ['192.0.2.1']
    assert cache.preferred(TEST_HOST) == '192.0.2.1'
    transport.close()


@pytest.mark.parametrize('failure', [
    httpx.ConnectError('refused'), httpx.ConnectTimeout('timed out'), httpx.PoolTimeout('pool timed out'),
])
def test_transport_retries_unsent_errors_for_posts_and_skips_failed_addresses_on_retry(failure, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(failure, attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request('POST', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    assert transport._failed == {(TEST_HOST, repr(('192.0.2.1', 80)))}

    cache.remember(TEST_HOST, '192.0.2.1')
    attempts.clear()
    response = transport.handle_request(httpx.Request('POST', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.2']
    transport.close()


def test_transport_preserves_connect_budget_after_a_read_failure(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(httpx.ReadTimeout('headers timed out'), attempts, '192.0.2.1')
    second = FakeTransport(None, attempts, '192.0.2.2')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': first,
        '192.0.2.2': second,
    }))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1', extensions={'timeout': {'connect': 1.0}})
    response = transport.handle_request(request)
    assert response.read() == b'{}'
    assert first.connect_timeouts == [pytest.approx(0.5)]
    assert second.connect_timeouts == [pytest.approx(1.0)]
    transport.close()


@pytest.mark.parametrize('status', [300, 302, 401, 403, 404])
def test_transport_does_not_cache_non_success_responses(status, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': FakeTransport(None, attempts, '127.0.0.1', status=status),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    response.close()
    assert response.status_code == status
    assert cache.preferred(TEST_HOST) is None
    assert transport._failed == set()
    assert transport._active_transports == {}
    transport.close()


@pytest.mark.parametrize('defer', [False, True])
@pytest.mark.parametrize(('status', 'failed', 'preferred'), [
    (200, False, ALIVE_ADDRESS),
    (404, False, None),
    (503, True, None),
])
def test_completed_response_address_policy(status, failed, preferred, defer, monkeypatch):
    """Retry a previously failed address and consume the entire response.

    A definitive error proves the address works but only success may cache it.
    A deferred API response must await confirmation even after its slot is free.
    """
    record = records(80)[0]
    transport = AddressTransport(AddressCache(), lambda *_: [record])
    transport._failed.add((TEST_HOST, address_key(record)))
    monkeypatch.setattr(transport, '_ordered', lambda *_: [record])
    monkeypatch.setattr(transport, '_create_transport', lambda *_: FakeTransport(None, [], ALIVE_ADDRESS, status))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1')
    request.extensions[addresses_module.DEFER_FINISH_EXTENSION] = defer
    with closing(transport):
        response = transport.handle_request(request)
        assert response.read() == b'{}'
        assert not transport._active_transports
        if defer:
            assert transport._failed
            assert transport.cache.preferred(TEST_HOST) is None
            addresses_module.finish_address_response(response, True)
        assert bool(transport._failed) is failed
        assert transport.cache.preferred(TEST_HOST) == preferred


def test_transport_preserves_a_retryable_response_before_a_connect_error(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(None, attempts, '192.0.2.1', status=503),
        '192.0.2.2': FakeTransport(httpx.ConnectError('refused'), attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.status_code == 503
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    transport.close()


@pytest.mark.parametrize('status', [408, 425, 429, 500, 503, 504])
def test_transport_tries_the_next_address_after_a_retryable_response(status, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(None, attempts, '192.0.2.1', status=status)
    second = FakeTransport(None, attempts, '192.0.2.2')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'192.0.2.1': first, '192.0.2.2': second}))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    assert cache.preferred(TEST_HOST) == '192.0.2.2'
    assert first.responses[0].is_closed
    assert transport._active_transports == {}
    transport.close()


def test_transport_closes_a_superseded_retryable_response(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.3', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(None, attempts, '192.0.2.1', status=503)
    second = FakeTransport(None, attempts, '192.0.2.2', status=503)
    third = FakeTransport(None, attempts, '192.0.2.3')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': first, '192.0.2.2': second, '192.0.2.3': third,
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert first.responses[0].is_closed
    assert second.responses[0].is_closed
    assert cache.preferred(TEST_HOST) == '192.0.2.3'
    transport.close()


def test_transport_closes_a_retryable_response_before_a_non_retryable_one(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(None, attempts, '192.0.2.1', status=503)
    second = FakeTransport(None, attempts, '192.0.2.2', status=404)
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'192.0.2.1': first, '192.0.2.2': second}))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.status_code == 404
    assert first.responses[0].is_closed
    response.close()
    transport.close()


def test_transport_marks_an_aborted_non_success_body_as_failed(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []

    class BrokenStream(httpx.SyncByteStream):
        def __iter__(self):
            raise httpx.RemoteProtocolError('truncated')

    class BrokenTransport(FakeTransport):
        def handle_request(self, _request):
            self.attempts.append(self.name)
            return httpx.Response(404, stream=BrokenStream())

    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': BrokenTransport(None, attempts, '127.0.0.1'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    with pytest.raises(httpx.RemoteProtocolError):
        response.read()
    assert transport._failed == {(TEST_HOST, repr(('127.0.0.1', 80)))}
    assert cache.preferred(TEST_HOST) is None
    transport.close()


def test_transport_closes_a_held_response_before_an_unexpected_error(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(None, attempts, '192.0.2.1', status=503)
    second = FakeTransport(RuntimeError('unexpected'), attempts, '192.0.2.2')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'192.0.2.1': first, '192.0.2.2': second}))
    with pytest.raises(RuntimeError):
        transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert first.responses[0].is_closed
    assert transport._active_transports == {}
    transport.close()


def test_transport_defers_cache_persistence_until_close(tmp_path, monkeypatch):
    path = tmp_path / 'addresses.json'
    cache = AddressCache(path)
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': FakeTransport(None, attempts, '127.0.0.1'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert cache.preferred(TEST_HOST) == ALIVE_ADDRESS
    assert not path.exists()
    transport.close()
    assert path.exists()


@pytest.mark.parametrize('outcome', ['success', 'lost', 'oversize', 'unconfirmed'])
def test_fragmented_reply_releases_buffer_and_reports_read_outcome(outcome, monkeypatch):
    """Hand off the original bytes and close the buffer even on a retained error.

    Feed a full binary frame through HTTPX, then optionally fail at EOF or
    send one extra byte. Record the address callback from _read_reply only.
    """
    class Buffer(BytesIO):
        result = None

        def getvalue(self):
            self.result = super().getvalue()
            return self.result

    class Parts(httpx.SyncByteStream):
        def __iter__(self):
            for start in range(0, len(frame), 65536):
                yield frame[start:start + 65536]
            if outcome == 'lost':
                raise httpx.ReadError('connection closed')
            if outcome != 'success':
                yield b'x'

    buffer = Buffer()
    monkeypatch.setattr(api_module, 'BytesIO', lambda: buffer, raising=False)
    frame = b'B' + bytes(range(256)) * 2048
    finished = []
    response = httpx.Response(200, stream=Parts())
    response.extensions[addresses_module.ADDRESS_FINISH_EXTENSION] = finished.append
    with closing(API(Settings(), 'test-token')) as api, closing(response):
        if outcome == 'success':
            body = api._read_reply(response, time.perf_counter(), len(frame))
            assert body == frame
            assert body is buffer.result
        else:
            expected = {'lost': httpx.ReadError, 'oversize': ProtocolError, 'unconfirmed': UnconfirmedResponseError}
            key = 'receipt' if outcome == 'unconfirmed' else None
            with pytest.raises(expected[outcome]) as error:
                api._read_reply(response, time.perf_counter(), len(frame), key)
            assert type(error.value) is expected[outcome]
        assert buffer.closed
        assert finished == [outcome == 'success']


def test_delayed_eof_timeout_does_not_cache_the_slow_address(tmp_path, monkeypatch):
    """Delay EOF past the body budget and verify the next call prefers another address."""
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []

    class DelayedEnd(httpx.SyncByteStream):
        def __iter__(self):
            yield b'{}'
            time.sleep(0.2)

    class SlowTransport(FakeTransport):
        def handle_request(self, _request):
            self.attempts.append(self.name)
            return httpx.Response(200, stream=DelayedEnd())

    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': SlowTransport(None, attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1')
    request.extensions[addresses_module.DEFER_FINISH_EXTENSION] = True
    response = transport.handle_request(request)
    now = time.perf_counter()
    with closing(API(Settings(request_timeout=0.1), 'valid-token', cache=cache)) as api, closing(response), pytest.raises(ServerUnavailableError):
        api._read_reply(response, now, 1024)
    assert cache.preferred(TEST_HOST) is None
    assert attempts == ['192.0.2.1']
    assert transport._failed == {(TEST_HOST, repr(('192.0.2.1', 80)))}

    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    assert cache.preferred(TEST_HOST) == '192.0.2.2'
    transport.close()


def test_transport_marks_a_failed_body_read_for_the_next_attempt(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []

    class BrokenStream(httpx.SyncByteStream):
        def __iter__(self):
            raise httpx.ReadError('body lost')

    class BrokenTransport(FakeTransport):
        def handle_request(self, _request):
            self.attempts.append(self.name)
            return httpx.Response(200, stream=BrokenStream())

    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': BrokenTransport(None, attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    with pytest.raises(httpx.ReadError):
        response.read()
    assert transport._failed == {(TEST_HOST, repr(('192.0.2.1', 80)))}
    assert cache.preferred(TEST_HOST) is None

    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    assert cache.preferred(TEST_HOST) == '192.0.2.2'
    transport.close()


@pytest.mark.parametrize('method', ['POST', 'PUT', 'PATCH', 'DELETE'])
@pytest.mark.parametrize('status', [408, 425, 429, 500, 503, 504])
def test_transport_returns_a_retryable_response_for_an_unsafe_method(method, status, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(None, attempts, '192.0.2.1', status=status),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request(method, 'http://api.mutacomp.test/v1'))
    assert response.status_code == status
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1']
    assert cache.preferred(TEST_HOST) is None
    assert transport._failed == {(TEST_HOST, repr(('192.0.2.1', 80)))}
    transport.close()


@pytest.mark.parametrize('method', ['POST', 'PUT', 'PATCH', 'DELETE'])
@pytest.mark.parametrize('failure', [httpx.ReadError('lost response'), httpx.WriteError('write failed')])
def test_transport_does_not_retry_an_uncertain_unsafe_request(method, failure, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(failure, attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    with pytest.raises(type(failure)):
        transport.handle_request(httpx.Request(method, 'http://api.mutacomp.test/v1'))
    assert attempts == ['192.0.2.1']
    assert transport._failed == {(TEST_HOST, repr(('192.0.2.1', 80)))}
    assert cache.preferred(TEST_HOST) is None
    transport.close()


@pytest.mark.parametrize('method', ['GET', 'HEAD', 'OPTIONS', 'TRACE'])
def test_transport_fails_over_safe_methods_after_a_retryable_response(method, tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(None, attempts, '192.0.2.1', status=503),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request(method, 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    transport.close()


@pytest.mark.parametrize(('scheme', 'port'), [('http', 80), ('https', 443)])
def test_transport_uses_the_default_port_for_each_scheme(scheme, port, tmp_path, monkeypatch):
    seen = []

    def resolver(_host, resolved_port):
        seen.append(resolved_port)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (ALIVE_ADDRESS, resolved_port))]

    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), resolver)
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        ALIVE_ADDRESS: FakeTransport(None, attempts, ALIVE_ADDRESS),
    }))
    response = transport.handle_request(httpx.Request('GET', f'{scheme}://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert seen == [port]
    transport.close()


def test_transport_uses_secure_http_transport_defaults(tmp_path, monkeypatch):
    """Check the HTTPX constructor arguments used when acquiring a new pool."""
    created = []
    original = httpx.HTTPTransport

    class SpyTransport(original):
        def __init__(self, *args, **kwargs):
            created.append(kwargs)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(addresses_module.httpx, 'HTTPTransport', SpyTransport)
    transport = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: records(80))
    idle_pool(transport, records(80)[0], TEST_HOST)
    assert created
    assert created[0].get('trust_env') is False
    assert created[0].get('verify') is not False
    transport.close()


def test_transport_marks_non_retryable_responses_without_failing_the_address(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: records(80))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '127.0.0.1': FakeTransport(None, attempts, '127.0.0.1', status=404),
    }))
    response = transport.handle_request(httpx.Request('POST', 'http://api.mutacomp.test/v1'))
    assert response.status_code == 404
    assert transport._failed == set()
    assert cache.preferred(TEST_HOST) is None
    assert transport._active_transports
    response.close()
    assert transport._failed == set()
    assert cache.preferred(TEST_HOST) is None
    assert transport._active_transports == {}
    transport.close()


def test_transport_clears_only_the_answering_failed_address(tmp_path, monkeypatch):
    first = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [first, second])
    transport._failed.add((TEST_HOST, address_key(second)))
    attempts: List[str] = []
    monkeypatch.setattr(transport, '_create_transport', fake_transport({
        '192.0.2.1': FakeTransport(httpx.ConnectError('refused'), attempts, '192.0.2.1'),
        '192.0.2.2': FakeTransport(None, attempts, '192.0.2.2'),
    }))
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1', '192.0.2.2']
    assert transport._failed == {(TEST_HOST, address_key(first))}
    assert cache.preferred(TEST_HOST) == '192.0.2.2'
    transport.close()


def test_transport_recovers_a_previously_failed_address(tmp_path, monkeypatch):
    cache = AddressCache(tmp_path / 'addresses.json')
    transport = AddressTransport(cache, lambda _host, _port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80)),
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80)),
    ])
    attempts: List[str] = []
    first = FakeTransport(httpx.ConnectError('refused'), attempts, '192.0.2.1')
    second = FakeTransport(httpx.ConnectError('refused'), attempts, '192.0.2.2')
    monkeypatch.setattr(transport, '_create_transport', fake_transport({'192.0.2.1': first, '192.0.2.2': second}))
    with pytest.raises(httpx.ConnectError):
        transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert len(transport._failed) == 2

    attempts.clear()
    first.outcome = None
    second.outcome = None
    response = transport.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))
    assert response.read() == b'{}'
    assert attempts == ['192.0.2.1']
    assert transport._failed == set()
    assert cache.preferred(TEST_HOST) == '192.0.2.1'
    transport.close()


def test_transport_handles_resolution_failures_and_exhausted_budget(tmp_path):
    def broken(_host, _port):
        raise socket.gaierror('cannot resolve')

    with pytest.raises(httpx.ConnectError, match='cannot resolve'):
        AddressTransport(AddressCache(tmp_path / 'addresses.json'), broken).handle_request(
            httpx.Request('GET', 'http://api.mutacomp.test/v1'),
        )

    def invalid(_host, _port):
        raise UnicodeError('invalid hostname')

    with pytest.raises(httpx.ConnectError, match='invalid hostname'):
        AddressTransport(AddressCache(tmp_path / 'addresses.json'), invalid).handle_request(
            httpx.Request('GET', 'http://api.mutacomp.test/v1'),
        )

    empty = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: [])
    with pytest.raises(httpx.ConnectError, match='No addresses resolved'):
        empty.handle_request(httpx.Request('GET', 'http://api.mutacomp.test/v1'))

    exhausted = AddressTransport(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: records(80))
    request = httpx.Request('GET', 'http://api.mutacomp.test/v1', extensions={'timeout': {'connect': 0.0}})
    with pytest.raises(httpx.ConnectTimeout, match='connect budget'):
        exhausted.handle_request(request)


@pytest.mark.parametrize('elapsed', [0.75, 1.0])
def test_provisioning_deadline_covers_all_addresses(tmp_path, monkeypatch, elapsed):
    """A retryable offer response uses the same budget across all IPs.

    Advance the clock inside the first address. A second address gets at most
    the remaining quarter second, or no request when the budget is gone.
    """
    now = [100.0]
    monkeypatch.setattr(time, 'perf_counter', lambda: now[0])
    attempts = []

    class SlowAddress(FakeTransport):
        def handle_request(self, request):
            now[0] += elapsed
            return super().handle_request(request)

    def resolve(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, host, (ip, port)) for ip in peers]

    peers = {
        '192.0.2.1': SlowAddress(None, attempts, 'first', status=503),
        '192.0.2.2': FakeTransport(None, attempts, 'second'),
    }
    with closing(API(Settings(), 'token', resolver=resolve, cache=AddressCache(tmp_path / 'addresses.json'))) as api:
        monkeypatch.setattr(api._client._transport, '_create_transport', fake_transport(peers))
        if elapsed < 1:
            api.request('GET', 'offer', deadline=101, attempts=1)
            assert peers['192.0.2.2'].connect_timeouts == [0.25]
        else:
            with pytest.raises(ServerUnavailableError):
                api.request('GET', 'offer', deadline=101, attempts=1)
            assert attempts == ['first']


@pytest.mark.parametrize('boundary', ['resolver', '_ordered', '_create_transport', '_acquire_transport'])
def test_relay_cannot_reopen_a_closed_connection_pool(boundary, auth_server, monkeypatch):
    """Pause a relay GET around DNS and pool acquisition, then close its API.

    HTTPX can still use a pool after close. Inspect both the transport map
    and the actual keep-alive connections once the worker has exited.
    During construction the worker holds the pool lock, so initiate close
    on another thread before allowing acquisition to finish.
    """
    paused, resume = threading.Event(), threading.Event()
    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'protocol_version', 'HTTP/1.1')
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _api: (None, []))
    api = API(settings(auth_server.port), 'token', resolver=lambda *_: records(auth_server.port), cache=AddressCache())
    transport = api._client._transport
    pools = []
    create = transport._create_transport

    def observe(record):
        pool = create(record)
        pools.append(pool)
        return pool

    def pause(*args):
        value = operation(*args)
        paused.set()
        assert resume.wait(5)
        return value

    monkeypatch.setattr(transport, '_create_transport', observe)
    operation = getattr(transport, boundary)
    monkeypatch.setattr(transport, boundary, pause)
    channel = Channel(api)
    channel.transport = 'http'
    channel._rx = 1
    try:
        assert channel.receive(0) is None
        pending = channel._pending
        assert paused.wait(3)
        channel.close()
        if boundary == '_create_transport':
            closing_pool = threading.Event()
            close = transport.close
            monkeypatch.setattr(transport, 'close', lambda: (closing_pool.set(), close()))
            with ThreadPoolExecutor(1) as executor:
                closing_api = executor.submit(api.close)
                assert closing_pool.wait(3)
                resume.set()
                closing_api.result(timeout=5)
        else:
            api.close()
            resume.set()
        pending.exception(timeout=5)
        assert not transport._transports
        assert not transport._active_transports
        assert not transport._resolved
        assert all(not pool._pool.connections for pool in pools)
    finally:
        resume.set()
        channel.close()
        api.close()
        for pool in pools:
            pool.close()


@pytest.mark.parametrize(('stage', 'method', 'status'), [
    ('close', 'GET', 200),
    ('stream', 'GET', 200),
    ('release', 'GET', 200),
    ('close', 'GET', 503),
    ('stream', 'GET', 503),
    ('release', 'GET', 503),
    ('cookies', 'GET', 200),
    ('register', 'GET', 200),
    ('register', 'GET', 403),
    ('register', 'GET', 503),
    ('register', 'DELETE', 503),
])
def test_interrupted_response_handoff_closes_active_pool(stage, method, status, auth_server, monkeypatch):
    """An interrupted HTTPX handoff must not strand a connection after close.

    Interrupt registration, cookie handling or automatic close after a full
    read. HTTPX marks the response closed before releasing its stream.
    Interrupt the underlying close before HTTPX enters httpcore. Check the
    pool before API shutdown and reuse the same connection after a full read.
    For a retryable status also interrupt the first address during failover.
    Retain the traceback so collection cannot help.
    """
    handler = auth_server.server.RequestHandlerClass
    send = handler.send_response
    monkeypatch.setattr(handler, 'send_response', lambda self, _code: send(self, status))
    pools = []

    def interrupt(_cookies, _response):
        pools.extend(transport._transports.values())
        raise KeyboardInterrupt

    if stage == 'register':
        register = ExitStack.callback

        def before_register(stack, callback, *args, **kwargs):
            if isinstance(getattr(callback, '__self__', None), httpx.Response):
                interrupt(None, callback.__self__)
            return register(stack, callback, *args, **kwargs)

        monkeypatch.setattr(ExitStack, 'callback', before_register)
    elif stage == 'cookies':
        monkeypatch.setattr(httpx.Cookies, 'extract_cookies', interrupt)
    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'protocol_version', 'HTTP/1.1')
    ports = [auth_server.port]
    with ExitStack() as stack:
        if status == 503 and stage in {'close', 'stream', 'release'}:
            ports.append(stack.enter_context(closing(AuthServer())).port)
        api = stack.enter_context(closing(API(settings(ports[0]), 'token', resolver=lambda *_: records(*ports), cache=AddressCache())))
        transport = api._client._transport
        if stage in {'close', 'stream', 'release'}:
            target, name = {
                'close': (addresses_module._ResultStream, 'close'),
                'stream': (httpx._transports.default.ResponseStream, 'close'),
                'release': (transport, '_release_transport'),
            }[stage]
            original = getattr(target, name)

            def interrupt_once(*_args):
                monkeypatch.setattr(target, name, original)
                interrupt(None, None)

            monkeypatch.setattr(target, name, interrupt_once)
        with pytest.raises(KeyboardInterrupt) as caught:
            api.request(method, 'auth/check')
        assert all(not pool._pool._requests for pool in pools)
        if stage == 'stream' and status == 200:
            pool, = pools
            connection, = pool._pool.connections
            assert connection.is_idle()
            api.request('GET', 'auth/check')
            assert pool._pool.connections == [connection]
    assert caught.value.__traceback__ is not None
    assert len(pools) == len(ports)
    assert not transport._active_transports
    assert not transport._transports
    assert all(not pool._pool.connections for pool in pools)


def test_repeated_close_preserves_the_next_requests_deadline(auth_server, monkeypatch):
    """An interrupted slot release must not reset a new HTTP/1.1 reader.

    Start the next request as soon as the first connection returns to the
    pool. Keep its response open while ExitStack retries the first close.
    """
    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'protocol_version', 'HTTP/1.1')
    cleared, pending = [], []
    clear = addresses_module._DeadlineStream.clear

    def track(stream):
        clear(stream)
        cleared.append(stream)

    with closing(API(settings(auth_server.port), 'token', resolver=lambda *_: records(auth_server.port), cache=AddressCache())) as api, ExitStack() as stack:
        transport = api._client._transport
        release = transport._release_transport

        def interrupt(_slot):
            monkeypatch.setattr(transport, '_release_transport', release)
            request = api._client.build_request('GET', api.base_url + '/auth/check', timeout=5)
            response = stack.enter_context(closing(api._client.send(request, stream=True)))
            stream = response.extensions['network_stream']
            assert stream is cleared[0]
            pending.append((response, stream, stream.deadline, stream.request_written_at))
            raise KeyboardInterrupt

        monkeypatch.setattr(addresses_module._DeadlineStream, 'clear', track)
        monkeypatch.setattr(transport, '_release_transport', interrupt)
        with pytest.raises(KeyboardInterrupt):
            api.request('GET', 'auth/check')
        (response, stream, deadline, written), = pending
        assert written is not None
        assert deadline > written
        assert (stream.deadline, stream.request_written_at) == (deadline, written)
        assert response.read() == AUTH_RESPONSE
        assert not transport._active_transports


@pytest.mark.parametrize('streaming', [False, True])
def test_interrupted_acquisition_releases_only_its_own_slot(streaming, auth_server, monkeypatch):
    """Interrupt a second request after its token was registered but before handoff.

    Keep the traceback and a real HTTP/1.1 socket alive. An idle connection
    must close with the API. An unfinished response owns its slot until read.
    """
    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'protocol_version', 'HTTP/1.1')
    with closing(API(settings(auth_server.port), 'token', resolver=lambda *_: records(auth_server.port), cache=AddressCache())) as api:
        request = api._client.build_request('GET', api.base_url + '/auth/check')
        with closing(api._client.send(request, stream=True)) as response:
            sock = response.extensions['network_stream'].get_extra_info('socket')
            transport = api._client._transport
            pool, = transport._transports.values()
            if not streaming:
                assert response.read() == AUTH_RESPONSE
            assert sock.fileno() >= 0
            acquire = transport._acquire_transport

            def interrupt(*args):
                acquire(*args)
                raise KeyboardInterrupt

            monkeypatch.setattr(transport, '_acquire_transport', interrupt)
            with pytest.raises(KeyboardInterrupt) as caught:
                api.request('GET', 'auth/check')
            api.close()
            if streaming:
                assert sock.fileno() >= 0
                assert response.read() == AUTH_RESPONSE
            assert caught.value.__traceback__ is not None
            assert sock.fileno() == -1
            assert not transport._active_transports
            assert not transport._transports
            assert not pool._pool.connections


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
def test_child_closes_active_socket_after_parent_api_shutdown(auth_server, monkeypatch):
    """A fork during an unfinished relay GET must not strand the inherited socket.

    Keep a real HTTP/1.1 response open past API.close, as a polling worker
    can do. The child has no such worker. The parent must still read the body.
    """
    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'protocol_version', 'HTTP/1.1')
    with closing(API(settings(auth_server.port), 'token', resolver=lambda *_: records(auth_server.port), cache=AddressCache())) as api:
        request = api._client.build_request('GET', api.base_url + '/auth/check')
        with closing(api._client.send(request, stream=True)) as response:
            sock = response.extensions['network_stream'].get_extra_info('socket')
            api.close()
            assert sock.fileno() >= 0
            pid = os.fork()
            if pid == 0:
                try:
                    api.close()
                    os._exit(int(sock.fileno() >= 0))
                except BaseException:  # noqa: BLE001 - report child errors to the parent.
                    os._exit(2)
            _, status = os.waitpid(pid, 0)
            assert response.read() == AUTH_RESPONSE
            assert status == 0
        assert sock.fileno() == -1


def test_inherited_stream_cleanup_is_independent_of_pool_state(monkeypatch):
    """Exercise the child hook on platforms without fork too.

    Retain an HTTP stream independently of its pool and check that closing
    one broken stream cannot prevent disposal of a second descriptor.
    """
    class BrokenSocket:
        def close(self):
            raise OSError('socket already gone')

    broken = BrokenSocket()
    with socket.socket() as sock:
        sockets = WeakSet([sock, broken])
        monkeypatch.setattr(addresses_module, '_sockets', sockets)
        addresses_module._close_inherited_streams()
        assert sock.fileno() == -1
        assert not sockets


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
@pytest.mark.parametrize('phase', ['connect', 'handshake'])
def test_fork_releases_unfinished_http_connection(phase, auth_server, tls_server, monkeypatch):
    """Fork while a background GET outlives API.close but has no pool entry yet.

    Pause a real socket during connection setup. The child must close its copy
    without interrupting the parent's HTTP or HTTPS request.
    """
    paused, resume = threading.Event(), threading.Event()
    held = []
    tls = phase == 'handshake'
    port = tls_server.port if tls else auth_server.port
    config = settings(port, request_timeout=10)
    if tls:
        config.api_url = f'https://{TEST_HOST}:{port}/v1'
        trusted = ssl.create_default_context(cafile=str(CERTIFICATE))
        original = httpx.HTTPTransport

        class LocalTransport(original):
            def __init__(self, **kwargs):
                super().__init__(**{**kwargs, 'verify': trusted})

        monkeypatch.setattr(addresses_module.httpx, 'HTTPTransport', LocalTransport)
    owner, method = (ssl.SSLSocket, 'do_handshake') if tls else (socket.socket, 'connect')
    operation = getattr(owner, method)

    def hold(sock, *args, **kwargs):
        if not tls:
            operation(sock, *args, **kwargs)
        if not tls or not sock.server_side:
            held.append(sock)
            paused.set()
            assert resume.wait(6)
        if tls:
            operation(sock, *args, **kwargs)

    monkeypatch.setattr(owner, method, hold)
    with closing(API(config, 'token', resolver=lambda *_: records(port), cache=AddressCache())) as api, ThreadPoolExecutor(1) as worker:
        pending = worker.submit(api.request, 'GET', 'auth/check')
        try:
            assert paused.wait(3)
            api.close()
            assert held[0].fileno() >= 0
            pid = os.fork()
            if pid == 0:
                os._exit(int(held[0].fileno() >= 0))
            _, status = os.waitpid(pid, 0)
        finally:
            resume.set()
        assert pending.result(timeout=5).status_code == 200
        assert status == 0
        assert held[0].fileno() == -1


@pytest.mark.parametrize('stage', ['last_reader', 'shutdown', 'refresh'])
def test_interrupt_during_close_releases_retired_pools(stage, auth_server, monkeypatch):
    """Keep a traceback across interruption at the first HTTP/1.1 pool close.

    Exercise the final reader after shutdown, plus DNS eviction and shutdown
    of two idle pools. Even a second pool must close before the interrupt escapes.
    """
    monkeypatch.setattr(auth_server.server.RequestHandlerClass, 'protocol_version', 'HTTP/1.1')
    ports = [auth_server.port]
    with closing(API(settings(ports[0]), 'token', resolver=lambda *_: records(*ports), cache=AddressCache())) as api:
        transport = api._client._transport
        request = api._client.build_request('GET', api.base_url + '/auth/check')
        with closing(api._client.send(request, stream=True)) as response:
            sock = response.extensions['network_stream'].get_extra_info('socket')
            if stage == 'last_reader':
                with ThreadPoolExecutor(1) as executor:
                    executor.submit(api.close).result(timeout=5)
                retire = response.read
            else:
                assert response.read() == AUTH_RESPONSE
                idle_pool(transport, records(81)[0], TEST_HOST)
                ports[:] = [82]
                retire = api.close if stage == 'shutdown' else lambda: transport._resolve(TEST_HOST, auth_server.port)
            pools = set(transport._transports.values())
            closed = []
            close = httpx.HTTPTransport.close

            def interrupt_once(pool):
                closed.append(pool)
                if len(closed) == 1:
                    raise KeyboardInterrupt
                close(pool)

            monkeypatch.setattr(httpx.HTTPTransport, 'close', interrupt_once)
            assert sock.fileno() >= 0
            with pytest.raises(KeyboardInterrupt) as caught:
                retire()
            assert caught.value.__traceback__ is not None
            assert sock.fileno() == -1
            assert set(closed[1:]) == pools
            assert all(not pool._pool.connections for pool in pools)
