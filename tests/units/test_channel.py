"""Transport contract tests with a real ephemeral QUIC endpoint and a scripted API."""

import asyncio
import base64
import gc
import json
import os
import socket
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor, TimeoutError as WaitTimeout
from contextlib import closing, contextmanager
from queue import Empty, Queue
from types import SimpleNamespace

import httpx
import pytest
from aioquic.quic.events import StreamDataReceived
from aioquic.quic.packet import QuicStreamFrame
from cantok import SimpleToken
from cryptography.hazmat.primitives.serialization import Encoding
from throng.errors import (
    InfrastructureError,
    InterruptedInstallationError,
    PreparationCommandFailedError,
)

import mutacomp.channel as channel_module
from mutacomp.api import API
from mutacomp.channel import (
    Channel,
    _address,
    _check_frame,
    _is_hello,
    _mapped,
    _open_udp,
    _Stream,
)
from mutacomp.errors import (
    APIError,
    ChannelProtocolError,
    InvalidTokenError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    OperationCancelledError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
    StateError,
)
from mutacomp.lease import HOST_NO_SPACE, Lease
from mutacomp.protocol import CHUNK_BYTES
from mutacomp.transfer import Transfer, message, response
from tests.quic_peer import identity, serve_peer

IDENTITY = '96c0b289-cc2b-4f57-a20e-65252fcd0c0d'
TICKET = 'a' * 64
OFFER = {'candidates': [], 'certificate': '', 'ticket': TICKET}
HELLO = b'J{"op":"hello"}'


class Relay:
    base_url = 'http://127.0.0.1/v1'

    def __init__(self):
        self.sent = []
        self.incoming = Queue()
        self.incoming.put(HELLO)
        self.selected = []
        self.attempts = []
        self.busy = 0
        self.reject = False
        self.mismatch = False

    def request(self, method, path, payload=None, content=None, **options):
        prefix = f'isolates/{IDENTITY}/'
        assert path.startswith(prefix)
        if path.endswith('/transport'):
            assert method == 'POST'
            self.selected.append(payload['transport'])
            return SimpleNamespace(status_code=200, mapping=lambda: {} if self.mismatch else payload)
        assert self.selected == ['http']
        if self.reject:
            raise APIError('retired', 409)
        if method == 'GET':
            assert options['raw']
            try:
                frame = self.incoming.get(timeout=0.02)
            except Empty:
                frame = b''
            return SimpleNamespace(content=frame, status_code=200 if frame else 204)
        assert path == f'{prefix}relay?seq={len(self.sent)}'
        self.attempts.append((path, content))
        if self.busy:
            self.busy -= 1
            raise APIError('busy', 429)
        self.sent.append(content)
        return SimpleNamespace(status_code=200, mapping=dict)


@pytest.fixture
def relay(monkeypatch):
    """A reserved port cannot receive the binding request as a real STUN server."""
    monkeypatch.setenv('MC_STUN_PORT', '70000')
    return Relay()


@contextmanager
def peer(greeting=HELLO):
    """An independent test server echoes every frame after authenticating the client."""
    state = SimpleNamespace(hellos=[], received=[], failures=[], disconnect=False)

    async def exchange(reader, writer):
        try:
            while True:
                count = int.from_bytes(await reader.readexactly(4), 'big')
                data = await reader.readexactly(count)
                if not state.hellos:
                    state.hellos.append(json.loads(data[1:]))
                    data = greeting
                else:
                    state.received.append(data)
                if state.disconnect:
                    writer.close()
                    return
                writer.write(len(data).to_bytes(4, 'big') + data)
                await writer.drain()
        except (EOFError, OSError):
            return
        except Exception as error:  # noqa: BLE001
            state.failures.append(error)

    with serve_peer(exchange) as (candidates, certificate):
        state.offer = dict(OFFER, candidates=candidates, certificate=certificate)
        yield state
    assert not state.failures


def test_idle_quic_peer_releases_udp_port_before_collection():
    """With no stream tasks, shutdown still has to drain the deferred socket close.

    Disable cyclic collection so a discarded event loop cannot hide a leak.
    """
    enabled = gc.isenabled()
    gc.disable()
    try:
        with peer() as agent:
            port = int(agent.offer['candidates'][0].split(':')[1])
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind(('127.0.0.1', port))
    finally:
        if enabled:
            gc.enable()


def test_quic_peer_waits_for_stream_cleanup(monkeypatch):
    """Stop the server before the client and require cancellation to finish.

    A loop turn in the handler's finally distinguishes awaiting cleanup
    from just requesting cancellation. Bound the wait in case it is skipped.
    """
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    streams = []

    async def hold(_reader, writer):
        streams.append(asyncio.current_task())
        writer.write(len(HELLO).to_bytes(4, 'big') + HELLO)
        try:
            await asyncio.sleep(5)
        finally:
            await asyncio.sleep(0)

    with closing(Channel(Relay())) as channel:
        with serve_peer(hold) as (candidates, certificate):
            channel.connect(IDENTITY, dict(OFFER, candidates=candidates, certificate=certificate), 5)
            assert channel.transport == 'p2p'
        stream, = streams
        assert stream.cancelled()


def test_quic_pins_identity_and_never_relays_after_loss(monkeypatch):
    """A confirmed route carries binary data, commands and replies on a single UDP stream."""
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    api = Relay()
    with peer() as agent, closing(Channel(api)) as channel:
        assert channel.candidates[0].startswith('127.0.0.1:')
        channel.connect(IDENTITY, agent.offer, 5)
        assert api.selected == ['p2p']
        assert agent.hellos == [{'op': 'hello', 'ticket': TICKET, 'isolate_id': IDENTITY}]
        assert channel.receive(0.005) is None
        frame = b'B' + bytes(range(256)) * 2048
        channel.send(frame, 5)
        assert channel.receive(10) == frame
        assert agent.received == [frame]
        agent.disconnect = True
        channel.send(b'J{"op":"run"}', 5)
        with pytest.raises(InfrastructureError):
            channel.receive(5)
        assert api.selected == ['p2p']
        assert not api.sent


@pytest.mark.parametrize('wrong_certificate', [True, False])
def test_initial_failure_chooses_relay(monkeypatch, wrong_certificate):
    """The wrong peer cannot receive a ticket. A malformed hello also prevents P2P."""
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    api = Relay()
    with peer(b'J{}') as agent, closing(Channel(api)) as channel:
        if wrong_certificate:
            agent.offer['certificate'] = base64.b64encode(identity()[1].public_bytes(Encoding.DER)).decode()
        channel.connect(IDENTITY, agent.offer, 6)
        assert bool(agent.hellos) != wrong_certificate
        assert api.selected == ['http']
        assert json.loads(api.sent[0][1:])['ticket'] == TICKET


@pytest.mark.parametrize('local', ['127.0.0.1', '240.0.0.1'])
@pytest.mark.parametrize('mapped', [45678, 0])
def test_bound_stun_preserves_port_and_finds_public_mapping(monkeypatch, local, mapped):
    """A bad STUN mapping or a reserved VPN address must not block reservation.

    Preserve the real UDP port and transaction while varying the reported
    interface and external port. Only usable candidates belong in the offer.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stun:
        stun.bind(('127.0.0.1', 0))
        stun.settimeout(2)
        monkeypatch.setenv('MC_STUN_PORT', str(stun.getsockname()[1]))
        packets = []

        def reply():
            packet, addr = stun.recvfrom(1024)
            packets.append((packet, addr))
            value = b'\x00\x01' + (mapped ^ 0x2112).to_bytes(2, 'big') + (0xc0000201 ^ 0x2112a442).to_bytes(4, 'big')
            stun.sendto(b'\x01\x01\x00\x10' + packet[4:] + b'\x00\x04\x00\x00\x00\x20\x00\x08' + value, addr)

        original = socket.socket.getsockname
        monkeypatch.setattr(socket.socket, 'getsockname', lambda sock: (local, original(sock)[1]))
        worker = threading.Thread(target=reply)
        worker.start()
        sock, candidates = _open_udp(Relay())
        worker.join()
        assert sock is not None
        with sock:
            packet, (_, port) = packets[0]
            assert len(packet) == 20
            assert packet[:8] == bytes.fromhex('000100002112a442')
            assert port == sock.getsockname()[1]
            expected = [f'127.0.0.1:{port}'] if local == '127.0.0.1' else []
            if mapped:
                expected.append('192.0.2.1:45678')
            assert candidates == expected


@pytest.mark.parametrize('failure', [KeyboardInterrupt, RuntimeError])
def test_interrupted_stun_releases_bound_port(failure, monkeypatch):
    """Interrupt discovery before Channel construction can hand off the socket.

    Retain the exception and rebind the actual port to rule out GC-based cleanup.
    """
    addresses = []

    def interrupt(sock, _size):
        addresses.append(sock.getsockname())
        raise failure

    monkeypatch.setenv('MC_STUN_PORT', '3478')
    monkeypatch.setattr(socket.socket, 'sendto', lambda _sock, packet, _addr: len(packet))
    monkeypatch.setattr(socket.socket, 'recvfrom', interrupt)
    with pytest.raises(failure) as caught:
        Channel(Relay())
    assert caught.value.__traceback__ is not None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as retry:
        retry.bind(addresses[0])


def test_stun_rejects_unmatched_answers_and_truncated_attributes():
    """A partial or unrelated STUN response cannot supply the public address."""
    assert _mapped(b'fail', b'1' * 12) is None
    assert _mapped(bytes.fromhex('010100002112a442') + b'2' * 12, b'1' * 12) is None
    assert _mapped(bytes.fromhex('010100042112a442') + b'1' * 12 + bytes.fromhex('00200008'), b'1' * 12) is None


@pytest.mark.parametrize('value', ['example.org:443', '127.0.0.1:0', '0.0.0.0:9', '224.0.0.1:123', '169.254.0.1:8', '127.0.0.1:65536'])
def test_invalid_candidate(value):
    """Reject unusable UDP destinations before trying to open a channel."""
    with pytest.raises(ProtocolError):
        _address(value)


@pytest.mark.parametrize(
    'data', [b'', b'B', b'xhi', b'B' + bytes(524289), b'J' + bytes(2_228_225)],
    ids=['empty', 'empty-chunk', 'unknown', 'oversized-chunk', 'oversized-json'],
)
def test_frame_limits(data):
    """Reject an unknown frame or a body one byte beyond the relevant ceiling."""
    with pytest.raises(ChannelProtocolError):
        _check_frame(data)


def test_binary_chunk_limit_excludes_tag_in_both_directions(configured, api_stub):
    """A 512 KiB payload fills one frame. Its next byte needs a new frame.

    Inspect actual upload chunks, then inject one oversized incoming chunk
    with a valid digest, bypassing the channel to check the file reader too.
    """
    data = bytes(524289)
    sizes = []

    def record(peer):
        send = peer.send

        def observe(frame, timeout):
            if frame.startswith(b'B'):
                sizes.append(len(_check_frame(frame)) - 1)
            send(frame, timeout)

        peer.send = observe

    api_stub.on_connect = record
    with configured.scope(state=data) as isolate:
        assert sizes == [524288, 1]
        peer = api_stub.channels[0]
        assert bytes(peer.archive) == data
        peer.data(data)
        transfer = isolate._transfer
        assert transfer.download(peer.descriptor(data), time.perf_counter() + 5) == data
        peer.incoming.put(b'B' + data)
        with pytest.raises(ChannelProtocolError, match='Invalid artifact chunk'):
            transfer.download(peer.descriptor(data), time.perf_counter() + 5)


def test_json_frame_ceiling(configured, api_stub):
    """Round-trip exactly 2,176 KiB of JSON through the encoder, frame and HTTP reader.

    The extra byte is legal JSON whitespace, so only a size check can reject it.
    """
    data = 'x' * (2_228_224 + 1 - len(message(op='received', data='')))
    frame = message(op='received', data=data)
    assert len(frame) == 2_228_224 + 1
    assert _check_frame(frame) == frame
    assert response(frame, 'received')['data'] == data
    with pytest.raises(ValueError, match='size limit'):
        message(op='received', data=data + 'x')
    with pytest.raises(ChannelProtocolError, match='bounded'):
        response(frame + b' ', 'received')
    path = 'isolates/' + api_stub.isolate_id + '/relay'
    api_stub.routes['GET', '/v1/' + path] = lambda _: httpx.Response(200, content=frame)
    with closing(API(configured.settings, 'credential')) as api:
        assert api.request('GET', path, raw=True).content == frame
        frame += b' '
        with pytest.raises(ProtocolError, match='size limit'):
            api.request('GET', path, raw=True)


def test_relay_retains_pending_read_and_retries_same_sequence(relay):
    """A busy relay must see the same sequence on retry and keep a pending read across cancellation."""
    relay.busy = 1
    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 2)
        assert channel.transport == 'http'
        assert relay.attempts[0] == relay.attempts[1]
        assert channel.receive(0.05) is None
        channel.send(b'J{"op":"cancel"}', 2)
        relay.incoming.put(b'B\x00abc')
        assert channel.receive(2) == b'B\x00abc'
        with pytest.raises(IsolateLostError):
            channel.connect(IDENTITY, OFFER, 2)
        with pytest.raises(OperationTimeoutError):
            channel.send(HELLO, -1)
        assert len(relay.sent) == 2


@pytest.mark.parametrize('send', [True, False])
def test_relay_fails_permanently_when_retired(relay, send):
    """A retired relay cannot accept later frames even if the first failure was on a read."""
    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 1)
        relay.reject = True
        operation = (lambda: channel.send(HELLO, 1)) if send else (lambda: channel.receive(1))
        with pytest.raises(IsolateLostError):
            operation()
        with pytest.raises(IsolateLostError):
            channel.send(HELLO, 1)


@pytest.mark.parametrize('stage', ['header', 'chunk', 'timeout'])
@pytest.mark.usefixtures('paused_cyclic_gc')
def test_failed_relay_send_releases_archive(relay, stage, monkeypatch):
    """Dropping a send error must release the entire upload before cyclic GC.

    Fail a real relay Future on the state header or the first binary frame.
    A marker tracks the bytes object after the caller and workers let go.
    """
    class Archive(bytes):
        pass

    class Marker:
        pass

    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 2)
        request = relay.request

        def reject(method, path, *, content=None, **kwargs):
            if content and (stage != 'chunk' or content.startswith(b'B')):
                if stage == 'timeout':
                    raise WaitTimeout
                raise APIError('retired', 409)
            return request(method, path, content=content, **kwargs)

        monkeypatch.setattr(relay, 'request', reject)
        transfer = Transfer(channel, SimpleNamespace(check=lambda: 5), 1024, 2, 0.01, None)
        archive = Archive(b'payload')
        archive.marker = Marker()
        marker = weakref.ref(archive.marker)
        try:
            transfer.upload(archive, '0' * 64, SimpleToken())
        except IsolateLostError as error:
            outcome = type(error)
        else:
            pytest.fail('retired relay accepted the upload')
        del archive
        assert outcome is (OperationTimeoutError if stage == 'timeout' else IsolateLostError)
        assert channel._closed.is_set()
        channel._relay.shutdown(wait=True)
        assert marker() is None


@pytest.mark.parametrize('phase', ['hello_read', 'hello_write', 'state', 'chunk', 'expired_lease'])
def test_allocation_cancellation_interrupts_relay_wait(phase, configured, api_stub, monkeypatch):
    """Use the real channel with a stalled HTTP peer. Cancel while waiting
    for a greeting or a write receipt, or expire the lease during the wait.
    Require cleanup before timeout, without starting a command.
    """
    monkeypatch.setattr('mutacomp.channel.Channel', Channel)
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (None, []))
    base = '/v1/isolates/' + api_stub.isolate_id
    api_stub.routes['POST', base + '/transport'] = lambda _: httpx.Response(200, json={'transport': 'http'})
    configured.settings.retry_attempts = 1
    token = SimpleToken()
    blocked = []

    class ExpiringLease(Lease):
        def check(self):
            if blocked:
                raise IsolateLeaseExpiredError('expired while waiting')
            return super().check()

    if phase == 'expired_lease':
        monkeypatch.setattr('mutacomp.manager.Lease', ExpiringLease)

    def stall(request):
        seq = int(request.url.params['seq'])
        if request.method == 'GET':
            if phase not in ('hello_read', 'expired_lease'):
                return httpx.Response(200, content=HELLO)
            time.sleep(0.025)
        elif seq != {'hello_write': 0, 'state': 1, 'chunk': 2}.get(phase):
            return httpx.Response(200, json={})
        blocked.append(seq)
        if phase != 'expired_lease':
            token.cancel()
        return httpx.Response(204 if request.method == 'GET' else 429)

    for method in ('POST', 'GET'):
        api_stub.routes[method, base + '/relay'] = stall
    with pytest.raises(IsolateLeaseExpiredError if phase == 'expired_lease' else OperationCancelledError):
        configured.run('never', token=token, state=b'x', provisioning_timeout=1, transfer_timeout=1, infrastructure_retries=0)
    assert 1 <= len(blocked) < 10
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1
    assert not any(b'"run"' in row.content for row in api_stub.requests)


def test_cancelled_direct_negotiation_does_not_select_a_transport(configured, api_stub, monkeypatch):
    """Cancel inside an outstanding QUIC handshake. The caller must stop the
    event loop and release capacity before a late failure can select HTTP.
    """
    monkeypatch.setattr('mutacomp.channel.Channel', Channel)
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (socket.socket(type=socket.SOCK_DGRAM), []))
    api_stub.offer['certificate'] = 'YWJj'
    token = SimpleToken()
    stopped = threading.Event()

    refs = []

    async def negotiate(direct, *_args):
        refs.append(weakref.ref(direct))
        token.cancel()
        try:
            await asyncio.sleep(0.4)
            return False
        finally:
            stopped.set()

    monkeypatch.setattr('mutacomp.channel._Direct.negotiate', negotiate)
    with pytest.raises(OperationCancelledError) as caught:
        configured.get(b'x', token=token, provisioning_timeout=1)
    assert stopped.is_set()
    gc.collect()
    assert caught.value.__traceback__ is not None
    assert refs[0]() is None
    assert not any(row.url.path.endswith('/transport') for row in api_stub.requests)
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1


def test_relay_backpressure_timeout(relay):
    """Repeated queue saturation must respect the caller's send deadline."""
    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 2)
        relay.busy = 100
        with pytest.raises(OperationTimeoutError):
            channel.send(HELLO, 0.02)


def test_mismatched_selection_stops_before_hello(relay):
    """Do not send a greeting if the API confirmed a different transport."""
    relay.mismatch = True
    with closing(Channel(relay)) as channel, pytest.raises(IsolateLostError):
        channel.connect(IDENTITY, OFFER, 1)
    assert not relay.sent


def test_missing_ticket_rejected(relay):
    """A malformed ticket must stop setup before the transport is selected."""
    with closing(Channel(relay)) as channel, pytest.raises(ProtocolError):
        channel.connect(IDENTITY, dict(OFFER, ticket='broken'), 1)
    assert not relay.selected


def test_invalid_agent_greeting(relay):
    """A malformed first frame must fail setup before any state is sent."""
    relay.incoming.get_nowait()
    relay.incoming.put(b'J{')
    assert not _is_hello(b'B{')
    with closing(Channel(relay)) as channel, pytest.raises(InfrastructureError):
        channel.connect(IDENTITY, OFFER, 1)


def test_invalid_certificate(monkeypatch):
    """An unreadable certificate in the offer must fail setup explicitly."""
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    with closing(Channel(Relay())) as channel, pytest.raises(ProtocolError):
        channel.connect(IDENTITY, dict(OFFER, candidates=['127.0.0.1:30001'], certificate='bad%cert'), 1)


def test_invalid_udp_reply_never_replaces_local_candidate(monkeypatch):
    """Even a matching STUN transaction must come from the selected address."""
    class FakeSocket:
        closed = False
        source = ('127.0.0.1', 3479)

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.close()

        def close(self):
            self.closed = True

        def connect(self, _):
            pass

        def bind(self, _):
            pass

        def getsockname(self):
            return '127.0.0.1', 4000

        def settimeout(self, _):
            pass

        def sendto(self, packet, _):
            self.request = packet

        def recvfrom(self, _):
            return self.request, self.source

        def setblocking(self, _):
            pass

    sockets = []

    def create(*_):
        sock = FakeSocket()
        sockets.append(sock)
        return sock

    monkeypatch.setenv('MC_STUN_PORT', '3478')
    monkeypatch.setattr(socket, 'socket', create)
    sock, addresses = _open_udp(Relay())
    assert addresses == ['127.0.0.1:4000']
    sock.close()
    FakeSocket.source = ('127.0.0.1', 3478)
    sock, addresses = _open_udp(Relay())
    assert addresses == ['127.0.0.1:4000']
    sock.close()

    def no_bind(*_):
        raise OSError

    monkeypatch.setattr(FakeSocket, 'bind', no_bind)
    assert _open_udp(Relay()) == (None, [])
    assert all(s.closed for s in sockets)


def test_pending_read_is_canceled_on_close(relay):
    """Closing a relay releases an unfinished read with a visible channel loss."""
    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 2)
        assert channel.receive(0.005) is None
        pending = channel._pending
    with pytest.raises(IsolateLostError):
        pending.result(2)


def test_closing_quic_during_read_releases_worker():
    """Closing a real QUIC connection must finish the outstanding receive task."""
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        assert channel.transport == 'p2p'
        assert channel.receive(0.01) is None
        pending = channel._pending
    assert pending.done()


def test_quic_waits_for_whole_frames_without_spending_credit():
    """Read fragmented frames on both sides of two coalesced frames.

    Count calls to the reader before the last byte. Starting readexactly
    on a partial body wakes its task for each UDP datagram. Credit must
    still advance only when a complete frame has been consumed. Split
    the last byte again to check the absolute offset and exact threshold.
    """
    async def check():
        stream = _Stream(('127.0.0.1', 3478), b'dummy')
        stream.connection.send_stream_data = lambda *_: None
        stream.transmit = lambda: None
        sizes = []
        read = stream.reader.readexactly

        async def observe(size):
            sizes.append(size)
            return await read(size)

        stream.reader.readexactly = observe
        task = asyncio.create_task(stream.read())
        packet = b'\0\0\0\5Bdata'
        for byte in packet[:-1]:
            stream.quic_event_received(StreamDataReceived(data=bytes([byte]), end_stream=False, stream_id=0))
            await asyncio.sleep(0)
            assert sizes == [4]
            assert not task.done()
            assert stream.connection.consumed == 0
        stream.quic_event_received(StreamDataReceived(data=packet[-1:] + packet * 2, end_stream=False, stream_id=0))
        for index in range(1, 4):
            frame = await asyncio.wait_for(task if index == 1 else stream.read(), 1)
            assert frame == b'Bdata'
            assert stream.connection.consumed == index * len(packet)
        task = asyncio.create_task(stream.read())
        stream.quic_event_received(StreamDataReceived(data=packet[:-1], end_stream=False, stream_id=0))
        await asyncio.sleep(0)
        assert sizes == [4, 5] * 3 + [4]
        assert stream.connection.consumed == 3 * len(packet)
        stream.quic_event_received(StreamDataReceived(data=packet[-1:], end_stream=False, stream_id=0))
        assert await asyncio.wait_for(task, 1) == b'Bdata'
        assert stream.connection.consumed == 4 * len(packet)
        stream.quic_event_received(StreamDataReceived(data=b'', end_stream=True, stream_id=0))
        with pytest.raises(asyncio.IncompleteReadError):
            await stream.read()

    asyncio.run(check())


def test_quic_writes_one_complete_frame_before_transmitting(monkeypatch):
    """Keep small writes together and enqueue large payloads without copying.

    Wrap the real sender to inspect object identity. At each transmit the
    complete frame, including its length, must already be in stream zero.
    """
    async def check():
        stream = _Stream(('127.0.0.1', 3478), b'dummy')
        stream.valid = True
        send = stream.connection.send_stream_data
        writes = []
        sent = []

        def record(stream_id, data):
            assert stream_id == 0
            writes.append(data)
            send(stream_id, data)

        def transmit():
            sent.append(bytes(stream.connection._streams[0].sender._buffer))

        monkeypatch.setattr(stream.connection, 'send_stream_data', record)
        monkeypatch.setattr(stream, 'transmit', transmit)
        expected = b''
        for size in (len(HELLO), 65536, 65537, CHUNK_BYTES + 1):
            frame = HELLO if size == len(HELLO) else b'B' + bytes(size - 1)
            prefix = size.to_bytes(4, 'big')
            writes.clear()
            await stream.write(frame)
            expected += prefix + frame
            assert sent == [expected]
            sent.clear()
            if size <= 65536:
                assert writes == [prefix + frame]
            else:
                assert writes == [prefix, frame]
                assert writes[1] is frame

    asyncio.run(check())


@pytest.mark.parametrize('lost', [False, True])
@pytest.mark.parametrize('before_read', [False, True])
def test_quic_partial_body_terminates_on_eof_or_loss(lost, before_read):
    """A short frame must fail even if the terminal event precedes the wait.

    End the stream with a byte still buffered. StreamReader.at_eof alone
    would miss this case because the buffer has not been drained yet.
    """
    async def check():
        stream = _Stream(('127.0.0.1', 3478), b'dummy')
        stream.quic_event_received(StreamDataReceived(data=b'\0\0\0\5B', end_stream=False, stream_id=0))
        task = asyncio.create_task(stream.read())
        if not before_read:
            await asyncio.sleep(0)
            assert not task.done()
        if lost:
            stream._lost()
            # A late fragment after STOP_SENDING cannot revive a failed stream.
            stream.quic_event_received(StreamDataReceived(data=b'data', end_stream=False, stream_id=0))
        else:
            stream.quic_event_received(StreamDataReceived(data=b'', end_stream=True, stream_id=0))
        with pytest.raises(ConnectionError if lost else asyncio.IncompleteReadError):
            await asyncio.wait_for(task, 1)
        assert stream.connection.consumed == 0

    asyncio.run(check())


def test_quic_rejects_bad_lengths_without_allocating():
    """Inject a length header and a stray stream to check rejection before the body arrives."""
    async def check():
        stream = _Stream(('127.0.0.1', 3478), b'dummy')
        stream.quic_event_received(StreamDataReceived(data=b'\xff' * 4, end_stream=False, stream_id=0))
        with pytest.raises(ChannelProtocolError):
            await stream.read()
        stream.close = lambda: None
        stream.quic_event_received(StreamDataReceived(data=b'junk', end_stream=False, stream_id=2))
        with pytest.raises(ConnectionError):
            await stream.read()

    asyncio.run(check())


@pytest.mark.parametrize('lost', [True, False])
def test_outstanding_writes_are_bounded(lost):
    """Fill the sender buffer and verify that a blocked write resumes on drain or fails on loss."""
    async def check():
        stream = _Stream(('127.0.0.1', 3478), b'dummy')
        stream.valid = True
        sender = SimpleNamespace(_buffer=b'\x00' * (4 * 1024 ** 2 + 1))
        stream._quic = SimpleNamespace(send_stream_data=lambda *_: None, _streams={0: SimpleNamespace(sender=sender)})
        stream.transmit = lambda: None
        task = asyncio.create_task(stream.write(HELLO))
        await asyncio.sleep(0)
        assert not task.done()
        sender._buffer = b''
        if lost:
            stream._lost()
            with pytest.raises(ConnectionError):
                await task
        else:
            await task

    asyncio.run(check())


@pytest.mark.parametrize('endpoint', ['select', 'post', 'get'])
def test_explicit_denial_stays_an_authorization_error(monkeypatch, relay, endpoint):
    """Preserve a 401 at each HTTP step so the caller can handle a rejected token."""
    def denied(*_args, **_kwargs):
        raise InvalidTokenError('unauthorized', 401)

    with closing(Channel(relay)) as channel:
        if endpoint != 'select':
            channel.connect(IDENTITY, OFFER, 2)
        monkeypatch.setattr(relay, 'request', denied)
        operation = {
            'select': lambda: channel.connect(IDENTITY, OFFER, 2),
            'post': lambda: channel.send(HELLO, 2),
            'get': lambda: channel.receive(2),
        }[endpoint]
        with pytest.raises(InvalidTokenError):
            operation()


def test_ambiguous_transport_confirmation_does_not_send_a_frame(monkeypatch, relay):
    """A conflicting selection reply leaves the route unknown, so no frame may follow."""
    def expired(*_args, **_kwargs):
        raise APIError('expired', 409)

    monkeypatch.setattr(relay, 'request', expired)
    with closing(Channel(relay)) as channel, pytest.raises(IsolateLostError):
        channel.connect(IDENTITY, OFFER, 1)
    assert not relay.sent


@pytest.mark.parametrize(('method', 'status', 'body'), [
    ('POST', 204, b''), ('POST', 202, b'{}'), ('POST', 200, b'{"unexpected":1}'),
    ('GET', 200, b''), ('GET', 206, HELLO), ('GET', 204, HELLO),
])
def test_invalid_http_receipt_never_advances_cursor(method, status, body, configured, api_stub, monkeypatch):  # noqa: PLR0913
    """Only an exact relay receipt can advance the sequence or confirm delivery of an ACK.

    Return a valid second frame so an incorrect retry of an empty 200 fails immediately.
    """
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (None, []))
    path = f'isolates/{IDENTITY}/relay'
    replies = iter([httpx.Response(status, content=body), httpx.Response(200, content=HELLO)])
    api_stub.routes[method, '/v1/' + path] = lambda _: next(replies)
    with closing(API(configured.settings, 'token')) as api, closing(Channel(api)) as channel:
        channel.transport = 'http'
        channel._url = f'isolates/{IDENTITY}'
        operation = (lambda: channel.send(b'J{"op":"ack"}', 2)) if method == 'POST' else (lambda: channel.receive(2))
        with pytest.raises(InfrastructureError):
            operation()
        assert channel._rx == channel._tx == 0


def test_ambiguous_greeting_is_not_a_handshake():
    """The hello frame must reject duplicate keys just like later control messages."""
    assert not _is_hello(b'J{"op":"error","op":"hello"}')


def test_first_candidate_timeout_retires_quic_timers(monkeypatch):
    """Keep one UDP port silent, then connect via the next address on the same loop.

    Inspect the pending retransmission when hello times out, before the old
    endpoint is discarded. Its callback must never write to a closed socket.
    The next attempt must keep the UDP port advertised during discovery.
    """
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    original = _Stream.hello
    abandoned = []

    async def observe(stream, frame):
        try:
            await original(stream, frame)
        except asyncio.CancelledError:
            abandoned.append(stream._timer)
            raise

    monkeypatch.setattr(_Stream, 'hello', observe)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent, peer() as agent, closing(Channel(Relay())) as channel:
        source_port = channel._udp.getsockname()[1]
        silent.bind(('127.0.0.1', 0))
        agent.offer['candidates'].insert(0, f'127.0.0.1:{silent.getsockname()[1]}')
        channel.connect(IDENTITY, agent.offer, 5)
        assert channel.transport == 'p2p'
        assert channel._direct.socket.get_extra_info('sockname')[1] == source_port
        channel.send(b'Babc', 5)
        assert channel.receive(5) == b'Babc'
        timer, = abandoned
        assert timer.cancelled()


def test_slow_quic_reader_keeps_the_channel_for_following_commands(monkeypatch):
    """Let a real peer echo 20 MiB before consuming any response.

    Outbound frames are independent of inbound stream credit. A full window
    must stall the sender, then reopen in order without losing the next frame.
    """
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    delivered = 0
    full = threading.Event()
    overflow = threading.Event()
    receive = _Stream.quic_event_received

    def observe(stream, event):
        nonlocal delivered
        receive(stream, event)
        if isinstance(event, StreamDataReceived):
            delivered += len(event.data)
            if delivered >= 16 * 1024 ** 2:
                full.set()
            if delivered > 16 * 1024 ** 2:
                overflow.set()

    monkeypatch.setattr(_Stream, 'quic_event_received', observe)
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 5)
        assert channel.transport == 'p2p'
        frames = [b'B' + bytes([index]) * (512 * 1024) for index in range(40)]
        for frame in frames:
            channel.send(frame, 30)
        assert full.wait(30)
        assert not overflow.wait(0.3)
        for frame in frames:
            assert channel.receive(30) == frame
        channel.send(b'J{"op":"ack"}', 5)
        assert channel.receive(5) == b'J{"op":"ack"}'
        channel.send(b'J{"op":"run"}', 5)
        assert channel.receive(5) == b'J{"op":"run"}'


@pytest.fixture
def advance_clock(monkeypatch):
    """Share a fixed, exactly representable start time across provisioning and HTTP retries."""
    now = 100.0

    def advance(delay):
        nonlocal now
        now += delay

    monkeypatch.setattr(time, 'perf_counter', lambda: now)
    monkeypatch.setattr('mutacomp.api.time', SimpleNamespace(perf_counter=time.perf_counter, sleep=advance))
    return advance


@pytest.mark.parametrize('stage', ['reserve', 'offer', 'transport', 'ready'])
@pytest.mark.usefixtures('advance_clock')
def test_provisioning_budget_caps_control_retries(stage, configured, api_stub, monkeypatch):
    """A two-second backoff must not send a second request on a one-second allocation.

    Advance a fake clock on sleep. For a lost reservation receipt keep its first
    key, since silently reserving under a new key could allocate two machines.
    """
    start = time.perf_counter()
    configured.settings.retry_backoff = 2
    base = '/v1/isolates/' + api_stub.isolate_id
    route = {
        'reserve': ('POST', '/v1/isolates'), 'offer': ('GET', base + '/offer'),
        'transport': ('POST', base + '/transport'), 'ready': ('GET', base),
    }[stage]
    if stage == 'transport':
        monkeypatch.setattr('mutacomp.channel.Channel', Channel)
        monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (None, []))

    def fail_once(_request):
        if stage != 'transport':
            del api_stub.routes[route]
        return httpx.Response(503)

    api_stub.routes[route] = fail_once
    with pytest.raises(InfrastructureError) as caught:
        configured.get(b'abc', provisioning_timeout=1)
    calls = [r for r in api_stub.requests if (r.method, r.url.path) == route]
    assert len(calls) == 1
    assert max(calls[0].extensions['timeout'].values()) <= 1
    assert time.perf_counter() - start <= 1
    if stage == 'reserve':
        assert caught.value.idempotency_key == calls[0].headers['Idempotency-Key']
    assert sum(r.method == 'DELETE' for r in api_stub.requests) == (stage != 'reserve')


@pytest.mark.parametrize('phase', ['busy', 'connect', 'reply', 'retry_busy', 'retry_connect'])
def test_relay_timeout_counts_only_possible_delivery(phase, configured, api_stub, monkeypatch):
    """Expire the outer wait while the sender is paused, without real sleeps.

    A full queue or a failed connection alone cannot settle a previous
    loss. An outstanding POST or a lost response before the pause can.
    Gate the real relay worker and finish it before restoring its clock.
    """
    waiting, release = threading.Event(), threading.Event()
    jobs, posts, submitted = [], [], []
    clock = SimpleNamespace(perf_counter=time.perf_counter)

    def pause(_delay):
        waiting.set()
        assert release.wait(5)

    def relay(request):
        posts.append(request.content)
        if phase.startswith('retry_') and len(posts) == 1:
            raise httpx.ReadError('reply lost')
        if phase.endswith('connect'):
            raise httpx.ConnectError('connection failed')
        if phase == 'reply':
            pause(0)
            return httpx.Response(200, json={})
        return httpx.Response(429)

    def timeout(future, _seconds):
        jobs.append(future)
        assert waiting.wait(5)
        clock.perf_counter = lambda: time.perf_counter() + 3600
        return 0.0

    configured.settings.retry_attempts = 1 + int(phase.endswith('connect')) + int(phase.startswith('retry_'))
    api_stub.routes['POST', '/v1/fixture/relay'] = relay
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _api: (None, []))
    with closing(API(configured.settings, 'token')) as api, closing(Channel(api)) as channel:
        channel.transport = 'http'
        channel._url = 'fixture'
        clock.sleep = lambda delay: None if phase.startswith('retry_') and len(posts) == 1 else pause(delay)
        monkeypatch.setattr('mutacomp.api.time', clock)
        monkeypatch.setattr(channel._closed, 'wait', pause)
        monkeypatch.setattr(channel, '_poll', timeout)
        try:
            with pytest.raises(OperationTimeoutError):
                channel.send(HELLO, 10, on_submit=lambda: submitted.append(True))
        finally:
            release.set()
            for job in jobs:
                job.exception(timeout=5)
    assert posts == [HELLO] * (1 + int(phase.startswith('retry_')))
    assert submitted == ([] if phase in ('busy', 'connect') else [True])


def test_relay_send_preserves_the_callers_deadline(relay):
    """The HTTP greeting shares the provisioning deadline. After setup a
    busy relay can retry a frame without resetting the caller's deadline.
    """
    deadlines = []
    request = relay.request

    def observe(method, path, **options):
        deadlines.append(options.get('deadline'))
        return request(method, path, **options)

    relay.request = observe
    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 2)
        selection, hello, reply = deadlines
        assert hello == pytest.approx(selection, abs=0.01)
        assert reply == pytest.approx(selection, abs=0.01)
        deadlines.clear()
        relay.busy = 1
        start = time.perf_counter()
        channel.send(b'Bdata', 1)
        assert len(deadlines) == 2
        assert deadlines[0] is not None
        assert deadlines[0] == deadlines[1]
        assert start + 1 <= deadlines[0] <= time.perf_counter() + 1


@pytest.mark.parametrize(('budget', 'status'), [(1, 429), (2, 429), (1, 503)])
def test_reservation_respects_pending_cleanup_delay(budget, status, configured, api_stub, advance_clock):
    """The last owner slot becomes free after 650 ms. Three fast retries
    would all fail. Honor Retry-After with the same key if time remains,
    or keep the last received HTTP status when the delay exhausts the budget.
    """
    configured.settings.retry_backoff = 0.1 if status == 429 else 1.0
    start = time.perf_counter()
    attempts = []

    def reserve(request):
        elapsed = time.perf_counter() - start
        attempts.append((elapsed, request.headers['Idempotency-Key']))
        if elapsed < 0.65:
            advance_clock(0.125)
            return httpx.Response(status, headers={'Retry-After': '1'} if status == 429 else {})
        return httpx.Response(202, json={
            'id': api_stub.isolate_id, 'status': 'provisioning', 'expires_at': '2099-01-01T00:00:00Z',
        })

    api_stub.routes['POST', '/v1/isolates'] = reserve
    if budget == 1:
        with pytest.raises(InfrastructureError) as failure:
            configured.run('work', state=b'x', provisioning_timeout=budget)
        assert attempts == [(0, failure.value.idempotency_key)]
        assert failure.value.status_code == status
        assert time.perf_counter() - start == 1
        assert not api_stub.commands
    else:
        assert configured.run('work', state=b'x', provisioning_timeout=budget).success
        assert attempts == [(0, attempts[0][1]), (1.125, attempts[0][1])]
        assert len(api_stub.commands) == 1


@pytest.mark.parametrize('transport', ['p2p', 'http'])
def test_pending_transport_choice_cannot_start_transfer(transport, configured, api_stub, monkeypatch):
    """A 202 echoes the requested route without confirming that the agent can use it.

    Observe a real QUIC peer and the HTTP trace. Only QUIC discovery may
    precede confirmation. Neither an archive nor a relay greeting may leave.
    """
    monkeypatch.setattr('mutacomp.channel.Channel', Channel)
    base = '/v1/isolates/' + api_stub.isolate_id
    api_stub.routes['POST', base + '/transport'] = lambda req: httpx.Response(202, json=json.loads(req.content))
    api_stub.routes['POST', base + '/relay'] = lambda _: httpx.Response(409)
    with peer() as agent:
        api_stub.offer = agent.offer if transport == 'p2p' else OFFER
        with pytest.raises(InfrastructureError):
            configured.get(b'example')
    selections = [json.loads(r.content) for r in api_stub.requests if r.url.path.endswith('/transport')]
    assert selections == [{'transport': transport}]
    assert len(agent.hellos) == int(transport == 'p2p')
    assert not agent.received
    assert not any(r.url.path.endswith('/relay') for r in api_stub.requests)
    assert [r.url.path for r in api_stub.requests if r.method == 'DELETE'] == [base]


@pytest.mark.parametrize('reply', ['state', 'lost', 'unconfirmed'])
@pytest.mark.parametrize('sequence', [2, 3])
def test_upload_rejection_before_concurrent_send_failure(sequence, reply, configured, api_stub, monkeypatch):
    """Keep a completed state rejection when a concurrent relay POST fails.

    Hold the pending relay GET until the first or second binary POST, then complete it
    before returning 503. The control plane still shows provisioning. A failed
    GET or an unexpected acknowledgement cannot confirm a state rejection.
    """
    waiting = threading.Event()
    opened = []
    configured.settings.retry_attempts = 1

    class ObservedChannel(Channel):
        def __init__(self, api):
            super().__init__(api)
            opened.append(self)

    def relay(request):
        seq = int(request.url.params['seq'])
        if request.method == 'GET':
            if seq == 0:
                return httpx.Response(200, content=HELLO)
            assert waiting.wait(3)
            if reply == 'lost':
                return httpx.Response(503)
            content = message(op='error', kind='state', error=HOST_NO_SPACE) if reply == 'state' else message(op='received')
            return httpx.Response(200, content=content)
        if seq == sequence:
            waiting.set()
            pending = opened[-1]._pending
            if pending is not None:
                pending.exception(timeout=3)
            return httpx.Response(503)
        return httpx.Response(200, json={})

    monkeypatch.setattr('mutacomp.channel.Channel', ObservedChannel)
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (None, []))
    base = '/v1/isolates/' + api_stub.isolate_id
    api_stub.routes['POST', base + '/transport'] = lambda _: httpx.Response(200, json={'transport': 'http'})
    api_stub.routes['GET', base] = lambda _: httpx.Response(200, json={'id': api_stub.isolate_id, 'status': 'provisioning'})
    for method in ('GET', 'POST'):
        api_stub.routes[method, base + '/relay'] = relay
    with pytest.raises(StateError if reply == 'state' else IsolateLostError) as caught:
        configured.run('never', state=b'x' * (CHUNK_BYTES * (sequence - 2) + 1), infrastructure_retries=int(reply == 'state'))
    if reply == 'state':
        assert str(caught.value) == HOST_NO_SPACE
    assert len(opened) == 1
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1


def test_quic_finalizer_on_event_loop_releases_worker():
    """Collection of a cyclic isolate can invoke channel.close on its QUIC thread.

    Schedule the same close on a real connected loop with a pending read.
    A bounded join detects waiting for the current loop from its own callback.
    """
    with peer() as agent:
        channel = Channel(Relay())
        channel.connect(IDENTITY, agent.offer, 6)
        assert channel.transport == 'p2p'
        assert channel.receive(0.01) is None
        direct = channel._direct
        pending = channel._pending
        direct.loop.call_soon_threadsafe(channel.close)
        direct.thread.join(timeout=3)
        assert not direct.thread.is_alive()
        assert direct.loop.is_closed()
        assert pending.done()


@pytest.mark.parametrize('stage', ['thread', 'register', 'endpoint'])
def test_interrupted_quic_construction_releases_resources(stage, monkeypatch):
    """Interrupt thread setup, loop registration or endpoint creation before handoff.

    Track real loops and rebind the UDP port with the traceback still alive.
    The latter detects a leaked duplicate even after the discovery socket closes.
    """
    loops = []
    new_loop = asyncio.SelectorEventLoop

    def interrupt(*_args, **_kwargs):
        raise RuntimeError('interrupted during construction')

    def create_loop():
        loop = new_loop()
        loops.append(loop)
        monkeypatch.setattr(loop, 'create_datagram_endpoint', interrupt)
        return loop

    monkeypatch.setattr(asyncio, 'SelectorEventLoop', create_loop)
    if stage == 'thread':
        monkeypatch.setattr(threading, 'Thread', interrupt)
    elif stage == 'register':
        monkeypatch.setattr(channel_module._loops, 'add', interrupt)
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind(('127.0.0.1', 0))
        address = udp.getsockname()
        monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (udp, []))
        offer = dict(OFFER, candidates=['127.0.0.1:1234'], certificate='YWJj')
        with closing(Channel(Relay())) as channel, pytest.raises(RuntimeError, match='interrupted during construction') as caught:
            channel.connect(IDENTITY, offer, 2)
    try:
        assert caught.value.__traceback__ is not None
        assert len(loops) == (0 if stage == 'thread' else 1)
        assert all(loop.is_closed() for loop in loops)
        with socket.socket(type=socket.SOCK_DGRAM) as retry:
            retry.bind(address)
    finally:
        for loop in loops:
            loop.close()


@pytest.mark.parametrize('started', [False, True])
def test_interrupted_quic_start_releases_loop(started, monkeypatch):
    """Simulate a startup failure or an interrupt just as Thread.start returns.

    Record the worker independently of channel ownership and clean it up
    manually if the regression leaves a running event loop behind.
    """
    original = threading.Thread.start
    created = []

    def start(thread):
        if thread.name != 'mutacomp-quic':
            return original(thread)
        created.append((thread, thread._target.__self__.loop))
        if started:
            original(thread)
        raise KeyboardInterrupt

    monkeypatch.setattr(threading.Thread, 'start', start)
    monkeypatch.setattr('mutacomp.channel._open_udp', lambda _: (socket.socket(type=socket.SOCK_DGRAM), []))
    offer = dict(OFFER, candidates=['127.0.0.1:1234'], certificate='YWJj')
    with closing(Channel(Relay())) as channel, pytest.raises(KeyboardInterrupt):
        channel.connect(IDENTITY, offer, 2)
    thread, loop = created[0]
    try:
        assert not thread.is_alive()
        assert loop.is_closed()
    finally:
        if thread.is_alive():
            loop.call_soon_threadsafe(loop.stop)
            thread.join(3)
        if not loop.is_closed():
            loop.close()


@pytest.mark.parametrize('interrupted', [False, True])
@pytest.mark.usefixtures('paused_cyclic_gc')
@pytest.mark.parametrize('retain_protocol', [False, True])
def test_closed_quic_releases_unread_output(interrupted, retain_protocol, monkeypatch):
    """A retained closed channel must release the unread QUIC receive window.

    Let the peer echo half a MiB and wait until it is buffered locally.
    Keep any interrupt from joining the loop alive. Even when the traceback
    retains the shutdown object, the receive window must be freed before
    cyclic GC. A lingering QUIC close timer would retain the entire stream.
    """
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        assert channel.transport == 'p2p'
        stream = weakref.ref(channel._direct.stream)
        channel.send(b'B' + bytes(CHUNK_BYTES), 5)
        deadline = time.monotonic() + 6
        while len(stream().reader._buffer) < CHUNK_BYTES:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        if retain_protocol:
            # Model a datagram transport that retains its protocol after abort.
            stream()._transport = SimpleNamespace(sendto=stream()._transport.sendto, protocol=stream())
        if interrupted:
            def interrupt():
                raise KeyboardInterrupt

            worker = channel._direct.thread
            with monkeypatch.context() as patch:
                patch.setattr(worker, 'join', interrupt)
                with pytest.raises(KeyboardInterrupt) as caught:
                    channel.close()
            worker.join(4)
            assert not worker.is_alive()
            assert caught.value.__traceback__ is not None
    assert stream() is None


@pytest.mark.parametrize('outbound', [True, False])
def test_closed_quic_releases_incomplete_transfers(outbound, monkeypatch):
    """Release queued payloads even if aioquic retains its streams until cyclic GC.

    After a real handshake drop outgoing datagrams to prevent acknowledgments
    or inject one frame beyond a gap in the receive window. Keep the underlying
    stream alive and inspect its buffer only after the loop thread exits.
    """
    async def interrupt(protocol):
        stream = protocol.connection._streams[0]
        if outbound:
            protocol._transport = SimpleNamespace(sendto=lambda *_args: None)
            await protocol.write(b'B' + bytes(CHUNK_BYTES))
            return stream.sender
        receiver = stream.receiver
        receiver.handle_frame(QuicStreamFrame(offset=receiver.highest_offset + CHUNK_BYTES, data=b'x'))
        return receiver

    monkeypatch.setenv('MC_STUN_PORT', '3478')
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        assert channel.transport == 'p2p'
        direct = channel._direct
        pending = asyncio.run_coroutine_threadsafe(interrupt(direct.stream), direct.loop).result(5)
        assert len(pending._buffer) >= CHUNK_BYTES
    assert not direct.thread.is_alive()
    assert len(pending._buffer) == 0


def test_quic_teardown_aborts_buffered_datagram(monkeypatch):
    """A full UDP send buffer must not keep the socket open after loop shutdown.

    Stall writes only on the connected client socket and enqueue a datagram
    before closing. Retain the transport so its destructor cannot mask a
    socket left open when the event loop stops with data still queued.
    """
    original = socket.socket.sendto
    blocked = threading.Event()

    def sendto(sock, *args):
        if sock.fileno() == client.fileno():
            blocked.set()
            raise BlockingIOError
        return original(sock, *args)

    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        direct = channel._direct
        transport = direct.socket
        client = transport.get_extra_info('socket')
        monkeypatch.setattr(socket.socket, 'sendto', sendto)
        direct.loop.call_soon_threadsafe(transport.sendto, b'x', direct.stream.peer)
        assert blocked.wait(3)
    assert client.fileno() == -1


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
def test_fork_discards_client_sockets_without_affecting_parent(configured, api_stub):
    """A live child must release its inherited sockets without contacting the agent.

    Inspect the datagram and wakeup descriptors before the child exits.
    The parent's QUIC connection must still exchange frames afterwards.
    """
    with configured.scope(state=b'x') as isolate, peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        direct = channel._direct
        descriptors = [direct.socket.get_extra_info('socket').fileno()]
        descriptors.extend(getattr(direct.loop, name).fileno() for name in ('_ssock', '_csock'))
        isolate._transfer.channel = channel
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                isolate.kill()
                if isolate._api._client.is_closed:
                    for fd in descriptors:
                        try:
                            os.fstat(fd)
                        except OSError:
                            continue
                        break
                    else:
                        status = 0
            finally:
                os._exit(status)
        assert os.waitpid(pid, 0)[1] == 0
        assert not isolate._api._client.is_closed
        channel.send(b'Blive', 3)
        assert channel.receive(3) == b'Blive'
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1


def test_fork_cleanup_handles_partially_created_loops(monkeypatch):
    """The child hook may see a loop before the UDP bind or during shutdown.

    Use real sockets in an isolated registry so coverage and platforms
    without fork can check both a live loop and a separate discovery socket
    without relying on sockets left by previous tests.
    """
    reader, writer = socket.socketpair()
    with socket.socket(type=socket.SOCK_DGRAM) as discovery, closing(reader), closing(writer), socket.socket(type=socket.SOCK_DGRAM) as udp:
        registry = [
            SimpleNamespace(loop=SimpleNamespace(_csock=reader, _ssock=writer)),
            SimpleNamespace(loop=SimpleNamespace(), udp=udp),
        ]
        pending = [discovery]
        monkeypatch.setattr(channel_module, '_discovery', pending)
        monkeypatch.setattr(channel_module, '_loops', registry)
        channel_module._after_fork()
        assert not pending
        assert discovery.fileno() == -1
        assert not registry
        assert [sock.fileno() for sock in (reader, writer, udp)] == [-1] * 3


def test_closed_channel_releases_completed_but_unclaimed_read(relay):
    """A timed-out read may finish just before shutdown.

    Keep the closed channel alive but drop the external Future reference.
    Its frame must not remain attached to an idle client.
    """
    with closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, OFFER, 2)
        assert channel.receive(0) is None
        pending = weakref.ref(channel._pending)
        relay.incoming.put(b'B' + bytes(CHUNK_BYTES))
        assert len(pending().result(timeout=3)) == CHUNK_BYTES + 1
    channel._relay.shutdown(wait=True)
    gc.collect()
    assert pending() is None


@pytest.mark.parametrize('io', ['send', 'receive'])
@pytest.mark.usefixtures('paused_cyclic_gc')
def test_saved_channel_error_does_not_pin_quic_window(io):
    """An exchange error must release the unread window before cyclic GC.

    Buffer an unread reply and report connection loss from the loop. Neither
    a Future nor the reader's stored exception may retain the stream.
    """
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        stream = weakref.ref(channel._direct.stream)
        channel.send(b'B' + bytes(CHUNK_BYTES), 5)
        deadline = time.monotonic() + 6
        while len(stream().reader._buffer) < CHUNK_BYTES:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        lost = threading.Event()
        channel._direct.loop.call_soon_threadsafe(stream()._lost)
        channel._direct.loop.call_soon_threadsafe(lost.set)
        assert lost.wait(3)
        with pytest.raises(IsolateLostError) as caught:
            channel.send(b'Bnext', 3) if io == 'send' else channel.receive(3)
    assert caught.value.__traceback__ is not None
    assert stream() is None


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
def test_fork_during_allocation_releases_reserved_udp_port(monkeypatch):
    """Before QUIC exists the child must also close the STUN source socket.

    Inspect the copy in the child, then verify the parent still owns its port.
    """
    monkeypatch.setenv('MC_STUN_PORT', '3478')
    with closing(Channel(Relay())) as channel:
        udp = channel._udp
        address = udp.getsockname()
        pid = os.fork()
        if pid == 0:
            os._exit(int(udp.fileno() != -1))
        assert os.waitpid(pid, 0)[1] == 0
        assert udp.getsockname() == address


def _stall_io(channel, operation, started, monkeypatch):
    """Signal the lease worker once QUIC or the HTTP relay is blocked."""
    async def stalled(*_):
        started.set()
        await asyncio.Event().wait()

    direct = channel._direct
    if direct is not None:
        monkeypatch.setattr(direct.stream, 'write' if operation == 'send' else 'read', stalled)
        return
    relay = channel.api
    request = relay.request
    relay.busy = 100 if operation == 'send' else 0

    def observe(method, *args, **kwargs):
        if method == ('POST' if operation == 'send' else 'GET'):
            started.set()
        return request(method, *args, **kwargs)

    monkeypatch.setattr(relay, 'request', observe)


@pytest.mark.parametrize('stage', ['work', 'prepare', 'packages'])
@pytest.mark.parametrize('transport', ['p2p', 'http'])
@pytest.mark.parametrize(('operation', 'status', 'expected'), [
    ('send', 401, InvalidTokenError),
    ('receive', 403, PermissionDeniedError),
])
def test_renewal_denial_interrupting_io_is_not_retried(stage, transport, operation, status, expected, configured, api_stub, monkeypatch):  # noqa: PLR0913
    """Deny renewal only once the command is blocked in the real transport.

    After one scripted ACK, block QUIC or the HTTP relay during setup or
    work. Check closure before releasing the transport. A lost-channel
    retry would allocate another isolate and repeat setup.
    """
    started = threading.Event()
    allocate = configured._get
    leases = []

    def attach(*args, **kwargs):
        isolate = allocate(*args, **kwargs)
        leases.append(isolate._transfer.lease)
        api_stub.on_send['ack'] = lambda *_: setattr(isolate._transfer, 'channel', channel)
        return isolate

    def renew(_request):
        assert started.wait(5)
        return httpx.Response(status)

    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = renew
    monkeypatch.setattr(configured, '_get', attach)
    # Bind the real close immediately, then switch I/O at the first ACK.
    api_stub.on_connect = lambda scripted: setattr(scripted, 'close', channel.close)
    if stage == 'work':
        configured.prepare = ['prepare']
    else:
        setattr(configured, stage, ['first', 'blocked'])
    configured.settings.renew_interval = 0.05
    configured.settings.poll_interval = 5
    relay = Relay()
    with peer() as agent, closing(Channel(relay)) as channel:
        channel.connect(IDENTITY, agent.offer if transport == 'p2p' else OFFER, 6)
        assert channel.transport == transport
        direct = channel._direct
        _stall_io(channel, operation, started, monkeypatch)
        wrapper = {'prepare': PreparationCommandFailedError, 'packages': InterruptedInstallationError}
        with ThreadPoolExecutor(1) as pool:
            work = pool.submit(configured.run, 'work', state=b'x', infrastructure_retries=1)
            try:
                assert started.wait(5)
                leases[0]._worker.join(3)
                assert channel._closed.is_set()
            finally:
                channel.close()
            with pytest.raises(wrapper.get(stage, expected)) as caught:
                work.result(timeout=3)
        denied = caught.value if stage == 'work' else caught.value.__cause__
        assert isinstance(denied, expected)
        assert denied.status_code == status
        assert [result.stdout for result in denied.results] == ['ok\n']
        assert len(leases) == 1
        assert not leases[0]._worker.is_alive()
        assert denied is not leases[0]._failure
        assert not leases[0]._failure.results
        assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1
        for worker in [direct.thread] if direct else channel._relay._threads:
            worker.join(3)
            assert not worker.is_alive()


def test_quic_finalizer_can_overlap_a_terminal_renewal(configured, api_stub, monkeypatch):
    """Closing on the QUIC thread and retiring the lease must not join each other.

    Release the denied renewal only after kill waits for its worker. Bound
    that join and skip the second close on regression to free the test loop.
    """
    entered, cancelled, stuck = threading.Event(), threading.Event(), threading.Event()
    provision = configured._provision

    def attached(api, stream, *args):
        computer = provision(api, stream, *args)
        stream.channel = channel
        return computer

    def renew(_request):
        entered.set()
        assert cancelled.wait(5)
        return httpx.Response(403)

    configured.settings.renew_interval = 0.1
    api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = renew
    monkeypatch.setattr(configured, '_provision', attached)
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        direct = channel._direct
        with configured.scope(state=b'x') as isolate:
            worker = isolate._transfer.lease._worker
            join = worker.join

            def bounded_join():
                cancelled.set()
                join(timeout=1)
                if worker.is_alive():
                    stuck.set()
                    monkeypatch.setattr(channel, 'close', lambda: None)

            monkeypatch.setattr(worker, 'join', bounded_join)
            assert entered.wait(4)
            direct.loop.call_soon_threadsafe(isolate.kill)
            direct.thread.join(timeout=4)
            join(timeout=2)
            assert not stuck.is_set()
            assert not direct.thread.is_alive()
            assert not worker.is_alive()
    assert sum(row.method == 'DELETE' for row in api_stub.requests) == 1


@pytest.mark.parametrize('phase', ['timeout', 'send', 'receive'])
def test_timed_out_or_cancelled_io_releases_quic_task(phase, monkeypatch):
    """A saved exception must not keep the cancelled QUIC task or stream alive.

    Pause the actual coroutine after the handshake. Trigger the write timeout
    or abort a poll from the allocation check while the I/O is in progress.
    """
    entered = threading.Event()

    async def blocked(_stream, *_args):
        entered.set()
        await asyncio.Event().wait()

    def cancel():
        assert entered.wait(3)
        raise OperationCancelledError('stopped')

    api = Relay()
    api.settings = SimpleNamespace(poll_interval=0.01)
    with peer() as agent, closing(Channel(api)) as channel:
        channel.connect(IDENTITY, agent.offer, 6)
        stream = weakref.ref(channel._direct.stream)
        monkeypatch.setattr(_Stream, 'read' if phase == 'receive' else 'write', blocked)
        if phase != 'timeout':
            channel.check_wait = cancel
        with pytest.raises(OperationTimeoutError if phase == 'timeout' else OperationCancelledError) as caught:
            channel.receive(3) if phase == 'receive' else channel.send(b'Bdata', 0.2 if phase == 'timeout' else 3)
    assert entered.is_set()
    gc.collect()
    assert caught.value.__traceback__ is not None
    assert stream() is None


def test_interrupted_relay_shutdown_stops_idle_workers(relay, monkeypatch):
    """Interrupt before the executor sees shutdown on an active HTTP channel.

    Keep the channel and its traceback alive so only an explicit shutdown
    can release the idle threads created by the handshake.
    """
    channel = Channel(relay)
    channel.connect(IDENTITY, OFFER, 2)
    workers = list(channel._relay._threads)
    assert workers
    shutdown = channel._relay.shutdown

    def interrupt(**_kwargs):
        monkeypatch.setattr(channel._relay, 'shutdown', shutdown)
        raise KeyboardInterrupt

    try:
        monkeypatch.setattr(channel._relay, 'shutdown', interrupt)
        with pytest.raises(KeyboardInterrupt) as caught:
            channel.close()
        for worker in workers:
            worker.join(1)
            assert not worker.is_alive()
        assert caught.value.__traceback__ is not None
    finally:
        shutdown()


@pytest.mark.parametrize('stage', ['lock', 'flag', 'udp', 'relay'])
def test_interrupted_relay_shutdown_still_closes_quic(stage, monkeypatch):
    """An interrupt between shutdowns cannot leave a detached QUIC worker.

    Interrupt once when taking the lock, publishing the flag, closing UDP
    or stopping the executor. Check that the first close alone stops QUIC
    and leaves no work for an idempotent second close.
    """
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 5)
        direct = channel._direct
        if stage == 'lock':
            lock = channel._lock

            @contextmanager
            def interrupted_lock():
                monkeypatch.setattr(channel, '_lock', lock)
                raise KeyboardInterrupt
                yield

            monkeypatch.setattr(channel, '_lock', interrupted_lock())
        else:
            target, name = {
                'flag': (channel._closed, 'set'),
                'udp': (socket.socket, 'close'),
                'relay': (channel._relay, 'shutdown'),
            }[stage]
            original = getattr(target, name)

            def interrupt(*args, **kwargs):
                if stage == 'udp' and args[0] is not channel._udp:
                    return original(*args, **kwargs)
                monkeypatch.setattr(target, name, original)
                if stage != 'udp':
                    original(*args, **kwargs)
                raise KeyboardInterrupt

            monkeypatch.setattr(target, name, interrupt)
        try:
            with pytest.raises(KeyboardInterrupt):
                channel.close()
            direct.thread.join(1)
            assert not direct.thread.is_alive()
            assert direct.udp.fileno() == -1
            channel.close()
        finally:
            if direct.thread.is_alive():
                direct.close()


def test_interrupted_quic_shutdown_drains_pending_tasks(monkeypatch):
    """Interrupt close while the loop has not yet started its shutdown coroutine.

    Hold the loop until join. An early loop.stop would then discard the
    scheduled task before it can close UDP and cancel the outstanding read.
    """
    entered, resume = threading.Event(), threading.Event()

    def hold():
        entered.set()
        assert resume.wait(5)

    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 5)
        direct = channel._direct
        assert channel.receive(0) is None
        pending = channel._pending
        join = direct.thread.join

        def release():
            resume.set()
            raise KeyboardInterrupt

        direct.loop.call_soon_threadsafe(hold)
        assert entered.wait(3)
        with monkeypatch.context() as patch:
            patch.setattr(direct.thread, 'join', release)
            with pytest.raises(KeyboardInterrupt) as caught:
                channel.close()
        join(4)
        assert caught.value.__traceback__ is not None
        assert not direct.thread.is_alive()
        assert direct.udp.fileno() == -1
        assert pending.done()


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='fork is required')
@pytest.mark.filterwarnings('ignore:This process.*:DeprecationWarning')
def test_fork_between_quic_candidates_closes_previous_socket(monkeypatch):
    """An aborted endpoint can still be awaiting the loop's close callback.

    Pause creation of the second endpoint, then fork. The child must close
    both duplicates and the parent must still complete its handshake.
    """
    entered, resume = threading.Event(), threading.Event()
    sockets = []
    hello = _Stream.hello

    async def attempt(stream, frame):
        if len(sockets) == 1:
            raise OSError('unreachable')
        await hello(stream, frame)

    with peer() as agent, closing(Channel(Relay())) as channel, ThreadPoolExecutor(1) as pool:
        offer = agent.offer
        offer['candidates'].insert(0, '127.0.0.1:1')
        create = asyncio.BaseEventLoop.create_datagram_endpoint

        async def pause(loop, factory, *, sock):
            sockets.append(sock)
            if len(sockets) == 2:
                entered.set()
                assert resume.wait(5)
            return await create(loop, factory, sock=sock)

        monkeypatch.setattr(_Stream, 'hello', attempt)
        monkeypatch.setattr(asyncio.BaseEventLoop, 'create_datagram_endpoint', pause)
        future = pool.submit(channel.connect, IDENTITY, offer, 6)
        try:
            assert entered.wait(3)
            pid = os.fork()
            if pid == 0:
                os._exit(int(any(sock.fileno() >= 0 for sock in sockets)))
            _, status = os.waitpid(pid, 0)
        finally:
            resume.set()
        future.result(timeout=6)
        assert status == 0
        assert channel.transport == 'p2p'
        channel.send(b'Bparent', 3)
        assert channel.receive(3) == b'Bparent'


def test_interrupted_fallback_does_not_close_loop_twice(monkeypatch):
    """Interrupt disposal after a rejected QUIC greeting, before selecting HTTP.

    A later channel.close must not schedule a coroutine on the stopped loop.
    """
    close = channel_module._Direct.close
    calls = []

    def interrupt(direct):
        calls.append(direct)
        assert len(calls) == 1
        close(direct)
        raise KeyboardInterrupt

    monkeypatch.setattr(channel_module._Direct, 'close', interrupt)
    api = Relay()
    with peer(b'J{}') as agent, closing(Channel(api)) as channel, pytest.raises(KeyboardInterrupt):
        channel.connect(IDENTITY, agent.offer, 5)
    assert not api.selected
    assert calls[0].loop.is_closed()


@pytest.mark.parametrize('stage', ['before', 'after', 'lease'])
def test_interrupt_at_quic_shutdown_submission_cannot_strand_loop(stage, monkeypatch):
    """Interrupt just before enqueue or after waking the loop to request shutdown.

    Hold the loop until both requests are queued. Count task submissions
    because the first task could cancel a duplicate before it starts.
    Bound join so a lost stop request cannot hang the test runner.
    """
    with peer() as agent, closing(Channel(Relay())) as channel:
        channel.connect(IDENTITY, agent.offer, 5)
        direct = channel._direct
        submit = direct.loop.call_soon_threadsafe
        join = direct.thread.join
        interrupted = False
        stops = []
        stop = direct._stop

        def interrupt(callback, *args, **kwargs):
            nonlocal interrupted
            if interrupted or threading.current_thread() is not threading.main_thread():
                return submit(callback, *args, **kwargs)
            interrupted = True
            if stage == 'after':
                submit(callback, *args, **kwargs)
            raise KeyboardInterrupt

        def observe():
            stops.append(1)
            return stop()

        resume = threading.Event()
        submit(resume.wait, 3)
        try:
            monkeypatch.setattr(direct, '_stop', observe)
            with monkeypatch.context() as patch:
                patch.setattr(direct.loop, 'call_soon_threadsafe', interrupt)
                patch.setattr(direct.thread, 'join', lambda: join(1))
                with pytest.raises(KeyboardInterrupt):
                    channel.close(wait=stage != 'lease')
            resume.set()
            channel.close()
            join(1)
            assert not direct.thread.is_alive()
            assert stops == [1]
            assert direct.loop.is_closed()
            assert direct.udp.fileno() == -1
        finally:
            resume.set()
            if direct.thread.is_alive():
                direct.close()
