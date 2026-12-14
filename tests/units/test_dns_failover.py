"""Local DNS scenarios for address failover and preferred-address caching."""

import json
import socket
import struct
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Tuple

import pytest

import mutacomp.addresses as addresses_module
from mutacomp.addresses import AddressCache, FailoverBackend, preferred_first
from mutacomp.api import API
from mutacomp.errors import ServerUnavailableError
from mutacomp.settings import Settings

DEAD_ADDRESS = '192.0.2.1'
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
        answers = b''.join(
            b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton(address)
            for address in self.answers
        )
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
        return result

    def close(self) -> None:
        self.closed.set()
        self.socket.close()
        self.thread.join(1)


class AuthServer:
    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = AUTH_RESPONSE if self.path == '/v1/auth/check' else b'{}'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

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


@pytest.fixture
def auth_server():
    server = AuthServer()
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


def settings(port: int, *, request_timeout: float = 0.5) -> Settings:
    return Settings(
        api_url=f'http://{TEST_HOST}:{port}/v1',
        request_timeout=request_timeout,
        retry_attempts=1,
    )


def check(port: int, dns_server: LocalDNS, cache: AddressCache, *, request_timeout: float = 0.5) -> None:
    with closing(API(settings(port, request_timeout=request_timeout), 'valid-token', resolver=dns_server.resolve, cache=cache)) as api:
        api.check()


def test_dns_failover_uses_the_next_address_and_remembers_it(tmp_path, dns, auth_server):
    dns_server = dns([DEAD_ADDRESS, ALIVE_ADDRESS])
    cache = AddressCache(tmp_path / 'addresses.json')
    check(auth_server.port, dns_server, cache)
    assert cache.preferred(TEST_HOST, auth_server.port) == ALIVE_ADDRESS
    assert AddressCache(tmp_path / 'addresses.json').preferred(TEST_HOST, auth_server.port) == ALIVE_ADDRESS


def test_dns_failover_uses_an_available_first_address(tmp_path, dns, auth_server):
    dns_server = dns([ALIVE_ADDRESS, DEAD_ADDRESS])
    cache = AddressCache(tmp_path / 'addresses.json')
    check(auth_server.port, dns_server, cache)
    assert cache.preferred(TEST_HOST, auth_server.port) == ALIVE_ADDRESS


def test_dns_failover_updates_a_stale_cached_address(tmp_path, dns, auth_server):
    cache = AddressCache(tmp_path / 'addresses.json')
    cache.remember(TEST_HOST, auth_server.port, DEAD_ADDRESS)
    check(auth_server.port, dns([ALIVE_ADDRESS, DEAD_ADDRESS]), cache, request_timeout=0.4)
    assert cache.preferred(TEST_HOST, auth_server.port) == ALIVE_ADDRESS


def test_dns_failover_reports_unavailable_when_all_addresses_fail(tmp_path, dns):
    cache = AddressCache(tmp_path / 'addresses.json')
    with pytest.raises(ServerUnavailableError):
        check(80, dns([DEAD_ADDRESS]), cache, request_timeout=0.2)
    assert cache.preferred(TEST_HOST, 80) is None


def test_preferred_first_rotates_only_for_a_known_address():
    first = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.1', 80))
    second = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, ('192.0.2.2', 80))
    assert preferred_first([first, second], None) == [first, second]
    assert preferred_first([first, second], '192.0.2.2') == [second, first]
    assert preferred_first([first, second], '192.0.2.3') == [first, second]


def test_address_cache_ignores_missing_malformed_and_irrelevant_files(tmp_path):
    missing = AddressCache(tmp_path / 'missing.json')
    assert missing.preferred(TEST_HOST, 80) is None

    malformed = tmp_path / 'malformed.json'
    malformed.write_text('{', encoding='utf-8')
    assert AddressCache(malformed).preferred(TEST_HOST, 80) is None

    array = tmp_path / 'array.json'
    array.write_text('[]', encoding='utf-8')
    assert AddressCache(array).preferred(TEST_HOST, 80) is None

    filtered = tmp_path / 'filtered.json'
    filtered.write_text(json.dumps({TEST_HOST: 1, 'other': ALIVE_ADDRESS}), encoding='utf-8')
    assert AddressCache(filtered).preferred(TEST_HOST, 80) is None
    assert AddressCache(filtered).preferred('other', 80) == ALIVE_ADDRESS


def test_address_cache_is_best_effort_without_a_path_or_with_a_write_error(tmp_path):
    memory = AddressCache()
    memory.remember(TEST_HOST, 80, ALIVE_ADDRESS)
    memory.remember(TEST_HOST, 80, ALIVE_ADDRESS)
    assert memory.preferred(TEST_HOST, 80) == ALIVE_ADDRESS

    blocked = AddressCache(tmp_path)
    blocked.remember(TEST_HOST, 80, ALIVE_ADDRESS)
    assert blocked.preferred(TEST_HOST, 80) == ALIVE_ADDRESS


def test_failover_backend_maps_resolution_and_connection_errors(tmp_path):
    def broken(_host: str, _port: int) -> List[addresses_module.AddressInfo]:
        raise socket.gaierror('cannot resolve')

    with pytest.raises(Exception, match='cannot resolve'):
        FailoverBackend(AddressCache(tmp_path / 'addresses.json'), broken).connect_tcp(TEST_HOST, 80)

    with pytest.raises(Exception, match='No addresses resolved'):
        FailoverBackend(AddressCache(tmp_path / 'addresses.json'), lambda _host, _port: []).connect_tcp(TEST_HOST, 80)

    with pytest.raises(Exception, match='connect budget'):
        FailoverBackend(AddressCache(tmp_path / 'addresses.json')).connect_tcp(ALIVE_ADDRESS, 80, timeout=0)


def test_failover_backend_supports_no_timeout_local_binding_and_socket_options(tmp_path):
    listener = socket.socket()
    listener.bind((ALIVE_ADDRESS, 0))
    listener.listen()
    port = listener.getsockname()[1]
    try:
        stream = FailoverBackend(AddressCache(tmp_path / 'addresses.json')).connect_tcp(
            ALIVE_ADDRESS, port, timeout=None, local_address=ALIVE_ADDRESS,
            socket_options=[(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)],
        )
        stream.close()
    finally:
        listener.close()


@pytest.mark.parametrize(('failure', 'message'), [
    (socket.timeout('timed out'), 'timed out'),
    (OSError('connection refused'), 'refused'),
])
def test_failover_backend_maps_socket_failures(failure, message, tmp_path, monkeypatch):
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
    backend = FailoverBackend(AddressCache(tmp_path / 'addresses.json'), lambda _host, port: [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, TEST_HOST, (DEAD_ADDRESS, port)),
    ])
    with pytest.raises(Exception, match=message):
        backend.connect_tcp(TEST_HOST, 80, timeout=1)
    assert closed == [True]
