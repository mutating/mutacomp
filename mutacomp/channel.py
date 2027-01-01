"""One authenticated QUIC stream or a bounded HTTPS relay for one isolate."""

import asyncio
import base64
import ipaddress
import json
import os
import re
import secrets
import selectors
import socket
import ssl
import threading
import time
from concurrent.futures import (
    CancelledError,
    Future,
    ThreadPoolExecutor,
    TimeoutError as WaitTimeout,
    wait,
)
from contextlib import suppress
from typing import (
    Awaitable,
    Callable,
    Dict,
    List,
    Optional,
    Set,
    Tuple,
    TypeVar,
    Union,
    cast,
)
from urllib.parse import urlsplit
from weakref import WeakSet

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import MAX_STREAM_DATA_FRAME_CAPACITY, QuicConnection
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    QuicEvent,
    StopSendingReceived,
    StreamDataReceived,
    StreamReset,
)
from aioquic.quic.packet import QuicFrameType
from aioquic.quic.packet_builder import QuicPacketBuilder
from aioquic.quic.recovery import QuicPacketSpace
from aioquic.quic.stream import QuicStream
from cryptography.hazmat.primitives.serialization import Encoding

from mutacomp.api import API, RelayDelivery
from mutacomp.errors import (
    APIError,
    ChannelProtocolError,
    InvalidTokenError,
    IsolateLostError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
)
from mutacomp.protocol import (
    CHUNK_BYTES,
    JSON_BYTES,
    array_value,
    decode_json,
    identifier,
    text,
)

Address = Tuple[str, int]
_T = TypeVar('_T')
_MAGIC = b'\x21\x12\xa4\x42'
_HANDSHAKE_SECONDS = 4.0
_RECEIVE_WINDOW = 16 << 20


def _address(value: str) -> Address:
    ip, _, raw = value.rpartition(':')
    try:
        address = ipaddress.IPv4Address(ip)
        port = int(raw)
    except ValueError:
        raise ProtocolError('Invalid IPv4 candidate.') from None
    if not 0 < port <= 65535 or address.is_multicast or address.is_unspecified or address.is_reserved or address.is_link_local:
        raise ProtocolError('Unusable IPv4 candidate.')
    return str(address), port


def _mapped(packet: bytes, nonce: bytes) -> Optional[str]:
    """Decode RFC 8489 XOR-MAPPED-ADDRESS for this IPv4 binding request."""
    if packet[:2] != b'\x01\x01' or packet[4:20] != _MAGIC + nonce or int.from_bytes(packet[2:4], 'big') != len(packet) - 20:
        return None
    offset = 20
    while offset + 4 <= len(packet):
        kind = packet[offset:offset + 2]
        size = int.from_bytes(packet[offset + 2:offset + 4], 'big')
        body = packet[offset + 4:offset + 4 + size]
        if kind == b'\x00\x20' and len(body) == size == 8 and body[:2] == b'\x00\x01':
            port = int.from_bytes(body[2:4], 'big') ^ 0x2112
            ip = ipaddress.IPv4Address(int.from_bytes(body[4:], 'big') ^ 0x2112A442)
            return f'{ip}:{port}'
        offset += 4 + (size + 3) // 4 * 4
    return None


def _open_udp(api: API) -> Tuple[Optional[socket.socket], List[str]]:
    """Keep the actual STUN source port reserved until QUIC takes over."""
    sock = None
    try:
        host = urlsplit(api.base_url).hostname or ''
        server = socket.gethostbyname(host), int(os.environ.get('MC_STUN_PORT', '3478'))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect(server)
            ip = cast(Address, route.getsockname())[0]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _discovery.add(sock)
        sock.bind(('0.0.0.0', 0))
        candidates: List[str] = []
        local = f'{ip}:{cast(Address, sock.getsockname())[1]}'
        with suppress(ProtocolError):
            _address(local)
            candidates.append(local)
        nonce = secrets.token_bytes(12)
        sock.settimeout(0.25)
        with suppress(OSError, ProtocolError):
            sock.sendto(b'\x00\x01\x00\x00' + _MAGIC + nonce, server)
            response, source = sock.recvfrom(1024)
            if cast(Address, source) == server:
                mapped = _mapped(response, nonce)
                if mapped is not None and mapped not in candidates:
                    _address(mapped)
                    candidates.append(mapped)
        sock.setblocking(False)
        return sock, candidates
    except BaseException as error:
        if sock is not None:
            sock.close()
        if isinstance(error, (OSError, ValueError, OverflowError)):
            return None, []
        raise


def _check_frame(frame: bytes) -> bytes:
    limit = {b'J': JSON_BYTES, b'B': CHUNK_BYTES}.get(frame[:1], 0)
    if not 1 < len(frame) <= limit + 1:
        raise ChannelProtocolError('Invalid frame type or length.')
    return frame


def _is_hello(frame: bytes) -> bool:
    try:
        return frame[:1] == b'J' and decode_json(frame[1:]) == {'op': 'hello'}
    except (ValueError, RecursionError):
        return False


class _Connection(QuicConnection):
    """Grant credit for frames consumed by the calling thread.

    aioquic normally grows MAX_STREAM_DATA on delivery to its asyncio
    protocol. Here the protocol reader can run far ahead of the caller.
    Keep the standard retransmission handler for lost window updates.
    """

    consumed = 0

    def _write_stream_limits(self, builder: QuicPacketBuilder, space: QuicPacketSpace, stream: QuicStream) -> None:  # noqa: ARG002 - aioquic callback
        if stream.max_stream_data_local - self.consumed <= _RECEIVE_WINDOW // 2:
            stream.max_stream_data_local = self.consumed + _RECEIVE_WINDOW
        if stream.max_stream_data_local_sent != stream.max_stream_data_local:
            frame = builder.start_frame(
                QuicFrameType.MAX_STREAM_DATA, capacity=MAX_STREAM_DATA_FRAME_CAPACITY,
                handler=self._on_max_stream_data_delivery, handler_args=(stream,),
            )
            frame.push_uint_var(cast(int, stream.stream_id))
            frame.push_uint_var(stream.max_stream_data_local)
            stream.max_stream_data_local_sent = stream.max_stream_data_local


class _NotSentError(ConnectionError):
    """The transport refused the frame before delivery was possible."""


class _Stream(QuicConnectionProtocol):
    """Drive only stream zero. Bound unconsumed data and queued writes separately."""

    def __init__(self, peer: Address, certificate: bytes) -> None:
        configuration = QuicConfiguration(
            is_client=True, alpn_protocols=['mc/1'], server_name='isolate.local',
            verify_mode=ssl.CERT_REQUIRED, cadata=ssl.DER_cert_to_PEM_cert(certificate).encode('ascii'),
            idle_timeout=30.0, max_stream_data=_RECEIVE_WINDOW,
        )
        self.connection = _Connection(configuration=configuration)
        super().__init__(self.connection)
        self.peer = peer
        self.certificate = certificate
        self.ready = asyncio.Event()
        self.valid = False
        self.reader = asyncio.StreamReader()
        # None marks EOF or loss, even when a short body is still buffered.
        self._received: Optional[int] = 0
        self._needed = 0
        self._frame_ready = asyncio.Event()

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, HandshakeCompleted):
            # Trust only the exact ephemeral certificate from the authenticated API.
            cert = self._quic.tls._peer_certificate
            self.valid = event.alpn_protocol == 'mc/1' and cert is not None and cert.public_bytes(Encoding.DER) == self.certificate
            self.ready.set()
        elif isinstance(event, (ConnectionTerminated, StreamReset, StopSendingReceived)):
            self._lost()
        elif isinstance(event, StreamDataReceived):
            if event.stream_id != 0:
                self._lost()
                self.close()
                return
            self.reader.feed_data(event.data)
            if event.end_stream:
                self.reader.feed_eof()
                self._received = None
                self._frame_ready.set()
            elif self._received is not None:
                self._received += len(event.data)
                if self._received >= self._needed:
                    self._frame_ready.set()

    def cancel_callbacks(self) -> None:
        # Other candidates share the event loop beyond this socket's lifetime.
        for handle in (self._timer, self._transmit_task):
            if handle is not None:
                handle.cancel()

    def _lost(self) -> None:
        self.valid = False
        self.ready.set()
        self.reader.set_exception(ConnectionError())
        self._received = None
        self._frame_ready.set()

    async def hello(self, frame: bytes) -> None:
        self.connect(self.peer)
        await self.ready.wait()
        await self.write(frame)
        if not _is_hello(await self.read()):
            raise ConnectionError

    async def write(self, frame: bytes) -> None:
        if not self.valid:
            raise _NotSentError
        # Queue a large payload without copying it into a prefixed bytes object.
        # Both writes are synchronous and transmit runs only after the frame is complete.
        prefix = len(frame).to_bytes(4, 'big')
        if len(frame) > 64 * 1024:
            self._quic.send_stream_data(0, prefix)
            self._quic.send_stream_data(0, frame)
        else:
            self._quic.send_stream_data(0, prefix + frame)
        self.transmit()
        # aioquic's StreamWriter.drain returns immediately. Its sender retains
        # data until ACK, so impose backpressure before accepting more chunks.
        while len(self._quic._streams[0].sender._buffer) > (4 << 20):
            await asyncio.sleep(0.005)
            if not self.valid:
                raise ConnectionError

    async def read(self) -> bytes:
        size = int.from_bytes(await self.reader.readexactly(4), 'big')
        if not 1 < size <= JSON_BYTES + 1:
            raise ChannelProtocolError('Invalid QUIC frame size.')
        # readexactly on a partial body would wake the task for every
        # datagram. Wait for the complete frame, EOF or a connection error.
        self._needed = self.connection.consumed + 4 + size
        if self._received is not None and self._received < self._needed:
            self._frame_ready.clear()
            await self._frame_ready.wait()
        frame = await self.reader.readexactly(size)
        self.connection.consumed += size + 4
        # Requeue stream zero for its credit update even when there are
        # no outbound frames until the whole result has been read.
        self.connection.send_stream_data(0, b'')
        self.transmit()
        return _check_frame(frame)


class _Direct:
    """Independent loop keeps QUIC ACKs, timers and loss detection alive between calls."""

    def __init__(self) -> None:
        self.thread = threading.Thread(target=self._run, name='mutacomp-quic', daemon=True)
        # Windows' proactor shuts down a failed candidate's duplicated socket,
        # which also disables the UDP port reserved for the remaining candidates.
        self.loop = asyncio.SelectorEventLoop()
        self._stopping = False
        self.stream: Optional[_Stream] = None
        self.socket: Optional[asyncio.DatagramTransport] = None
        self.udp: Optional[socket.socket] = None

    def _run(self) -> None:
        try:
            self.loop.run_forever()
        finally:
            # A retained interrupt in close() can outlive the worker.
            # QUIC close schedules a timer that can retain the unread receive window.
            if self.stream is not None:
                self.stream.cancel_callbacks()
                # A failed read attaches the unread window to the stored exception's traceback.
                self.stream.reader.set_exception(ConnectionError())
                # Some aborted UDP transports keep their protocol alive.
                self.stream._transport = None
                # aioquic's internal cycles can retain unacknowledged and out-of-order data.
                for stream in self.stream.connection._streams.values():
                    stream.sender._buffer.clear()
                    stream.receiver._buffer.clear()
            self.stream = self.socket = None
            self.loop.close()

    async def negotiate(self, udp: socket.socket, addresses: List[Address], cert: bytes, hello: bytes, timeout: float) -> bool:
        deadline = self.loop.time() + timeout
        for index, peer in enumerate(addresses):
            try:
                stream = _Stream(peer, cert)

                def factory(stream: _Stream = stream) -> _Stream:
                    return stream

                self.udp = udp.dup()
                # abort() can defer closing the previous candidate by one tick.
                _discovery.add(self.udp)
                try:
                    endpoint, _ = await cast('Awaitable[Tuple[asyncio.DatagramTransport, object]]', self.loop.create_datagram_endpoint(factory, sock=self.udp))
                except BaseException:
                    self.udp.close()  # The event loop may have rejected the socket before taking ownership.
                    raise
                try:
                    await asyncio.wait_for(stream.hello(hello), (deadline - self.loop.time()) / (len(addresses) - index))
                except BaseException:
                    stream.cancel_callbacks()
                    endpoint.abort()
                    raise
            except (asyncio.TimeoutError, OSError, EOFError, ValueError, NotImplementedError, ChannelProtocolError):
                continue
            self.stream, self.socket = stream, endpoint
            return True
        return False

    async def _stop(self) -> None:
        try:
            if self.stream is not None:
                self.stream.close()
            if self.socket is not None:
                self.socket.abort()  # The loop will not flush a blocked datagram after shutdown.
            tasks = cast('Set[asyncio.Task[object]]', asyncio.all_tasks())
            current = cast('Optional[asyncio.Task[object]]', asyncio.current_task())
            pending = [task for task in tasks if task is not current]
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            # The caller can be interrupted as soon as it wakes this loop.
            # Let the loop finish the task and its callbacks before stopping.
            self.loop.call_soon(self.loop.stop)

    def _request_stop(self) -> None:
        # Only the loop thread touches this flag. A repeated wakeup is safe.
        if not self._stopping:
            self._stopping = True
            self.loop.create_task(self._stop())

    def close(self, *, wait: bool = True) -> None:
        if self.thread.ident is None:
            self.loop.close()
            return
        # The cyclic GC can finalize the isolate on the QUIC thread itself.
        if threading.current_thread() is self.thread:
            self._request_stop()
            return
        try:
            self.loop.call_soon_threadsafe(self._request_stop)
        except BaseException:
            # An interrupt may arrive on either side of enqueue. The loop
            # may even have finished closing by the time we retry.
            with suppress(RuntimeError):
                self.loop.call_soon_threadsafe(self._request_stop)
            raise
        if wait:  # The loop may itself be joining the lease worker.
            self.thread.join()


_loops: 'WeakSet[_Direct]' = WeakSet()
_discovery: 'WeakSet[socket.socket]' = WeakSet()


def _after_fork() -> None:
    # The loop owner vanished. Close local copies without sending QUIC
    # packets or unregistering descriptors from the parent's shared selector.
    # Do this before a child can reuse a non-inherited kqueue descriptor.
    for sock in list(_discovery):
        sock.close()
    _discovery.clear()
    for direct in list(_loops):
        udp: Optional[socket.socket] = getattr(direct, 'udp', None)
        if udp is not None:
            udp.close()
        for name in ('_selector', '_ssock', '_csock'):
            resource: Optional[Union[selectors.BaseSelector, socket.socket]] = getattr(direct.loop, name, None)
            if resource is not None:
                resource.close()
    _loops.clear()


with suppress(AttributeError):  # Platforms without fork have no inherited sockets.
    os.register_at_fork(after_in_child=_after_fork)


class Channel:
    """One reader and serialized writers; never change transport after selection."""

    def __init__(self, api: API) -> None:
        self.api = api
        self.transport = ''
        self._url = ''
        self._tx = 0
        self._rx = 0
        self._lock = threading.Lock()
        self._sending = threading.Lock()
        self._closed = threading.Event()
        self._direct: Optional[_Direct] = None
        self._relay = ThreadPoolExecutor(max_workers=2, thread_name_prefix='mutacomp-http')
        self._pending: Optional[Future[bytes]] = None
        self.check_wait: Optional[Callable[[], None]] = None
        self._udp, self.candidates = _open_udp(api)

    def _poll(self, pending: 'Future[_T]', timeout: float) -> float:
        # Keep one send or read in flight. During allocation the caller also
        # needs to check its token and lease when the peer stops responding.
        # A saved callback error must not retain the Future and QUIC task.
        try:
            check = self.check_wait
            if check is not None:
                deadline = time.monotonic() + timeout
                interval = self.api.settings.poll_interval
                while timeout > interval and not wait((pending,), timeout=interval).done:
                    check()
                    timeout = deadline - time.monotonic()
            return timeout
        finally:
            del pending

    def connect(self, isolate_id: str, offer: Dict[str, object], timeout: float) -> None:
        if self.transport or self._closed.is_set():
            raise IsolateLostError('Isolate channel is unavailable.')
        deadline = time.perf_counter() + timeout
        self._url = 'isolates/' + identifier(isolate_id)
        ticket = text(offer.get('ticket'))
        candidates = array_value(offer.get('candidates'))
        certificate = text(offer.get('certificate'))
        if len(candidates) > 16 or len(certificate) > 16384 or not re.fullmatch('[0-9a-f]{64}', ticket):
            raise ProtocolError('Invalid isolate connection offer.')
        greeting = {'op': 'hello', 'isolate_id': isolate_id, 'ticket': ticket}
        hello = b'J' + json.dumps(greeting, separators=(',', ':')).encode()
        addresses = [_address(text(item)) for item in candidates]
        direct = False
        if self._udp is not None and addresses and certificate:
            try:
                cert = base64.b64decode(certificate, validate=True)
            except ValueError:
                raise ProtocolError('Invalid agent certificate.') from None
            self._direct = _Direct()
            _loops.add(self._direct)
            # Publish ownership before start() can be interrupted.
            self._direct.thread.start()
            attempt = self._direct.negotiate(self._udp, addresses, cert, hello, min(timeout, _HANDSHAKE_SECONDS))
            pending = asyncio.run_coroutine_threadsafe(attempt, self._direct.loop)
            try:
                self._poll(pending, min(timeout, _HANDSHAKE_SECONDS))
                direct = pending.result()
            finally:
                del attempt, pending
            if not direct:
                try:
                    self._direct.close()
                finally:
                    self._direct = None
        if self._udp is not None:
            self._udp.close()
        self.transport = 'p2p' if direct else 'http'
        self._confirm_transport(deadline)
        if not direct:
            self.send(hello, deadline - time.perf_counter())
            reply = self.receive(deadline - time.perf_counter())
            if reply is None or not _is_hello(reply):
                raise IsolateLostError('Missing or invalid agent handshake.')

    def _confirm_transport(self, deadline: float) -> None:
        # If the selection request reached the API, its result is immutable.
        # An uncertain reply cannot safely switch the same isolate to HTTP.
        try:
            receipt = self.api.request('POST', self._url + '/transport', payload={'transport': self.transport}, deadline=deadline)
            selected = receipt.mapping()
        except (InvalidTokenError, PermissionDeniedError):
            raise
        except (APIError, ProtocolError):
            raise IsolateLostError('The isolate transport could not be confirmed.') from None
        if receipt.status_code != 200 or selected.get('transport') != self.transport:
            raise IsolateLostError('The server did not confirm the selected transport.')

    def _ensure_open(self) -> None:
        if self._closed.is_set() or not self.transport:
            raise IsolateLostError('Isolate channel is closed.')

    def _post(self, frame: bytes, deadline: float, delivery: RelayDelivery) -> None:
        while not self._closed.is_set():
            try:
                receipt = self.api.request('POST', f'{self._url}/relay?seq={self._tx}', content=frame, deadline=deadline, delivery=delivery)
                if receipt.status_code != 200 or receipt.mapping():
                    raise ProtocolError('Invalid relay acknowledgement.')
            except (APIError, OperationTimeoutError) as error:
                if isinstance(error, APIError) and error.status_code == 429:
                    self._closed.wait(0.05)
                    continue
                # A refusal on retry says nothing about a lost earlier reply.
                if delivery.uncertain:
                    if isinstance(error, OperationTimeoutError):
                        raise WaitTimeout from None
                    raise ConnectionError from None
                if isinstance(error, (InvalidTokenError, PermissionDeniedError, OperationTimeoutError)):
                    raise
                raise _NotSentError from None
            else:
                self._tx += 1
                return
        if delivery.uncertain:
            raise ConnectionError
        raise IsolateLostError('Isolate relay closed.')

    def _get(self, deadline: Optional[float]) -> bytes:
        while not self._closed.is_set():
            reply = self.api.request('GET', f'{self._url}/relay?seq={self._rx}', raw=True, deadline=deadline)
            if reply.status_code == 204 and not reply.content:
                continue
            if reply.status_code != 200:
                raise ProtocolError('Unexpected relay status.')
            frame = _check_frame(reply.content)
            self._rx += 1
            return frame
        raise IsolateLostError('Isolate relay closed.')

    def send(self, frame: bytes, timeout: float, *, on_submit: Optional[Callable[[], None]] = None) -> None:
        _check_frame(frame)
        if timeout <= 0:
            raise OperationTimeoutError('No time left to send the isolate frame.')
        delivery = None
        timed_out: Optional[bool] = None
        with self._sending:
            with self._lock:
                self._ensure_open()
                if self._direct and self._direct.stream:
                    sent = asyncio.run_coroutine_threadsafe(self._direct.stream.write(frame), self._direct.loop)
                else:
                    delivery = RelayDelivery()
                    sent = self._relay.submit(self._post, frame, time.perf_counter() + timeout, delivery)
            try:
                timeout = self._poll(sent, timeout)
                try:
                    sent.result(timeout)
                except WaitTimeout:
                    if delivery is not None and not delivery.in_flight and not delivery.uncertain:
                        on_submit = None
                    timed_out = True
                except (InvalidTokenError, PermissionDeniedError):
                    self.close()
                    raise
                except (APIError, ProtocolError, RuntimeError, OSError, CancelledError, KeyError, ValueError) as error:
                    if isinstance(error, _NotSentError):
                        on_submit = None
                    timed_out = False
            finally:
                del sent
            if timed_out is not None:
                self.close()
        # Success and an uncertain delivery both supersede an earlier loss.
        # Local refusal and explicit relay denial leave it unresolved. Drop
        # old output outside the channel locks, before waiting for the result.
        if on_submit is not None:
            on_submit()
        if timed_out is None:
            return
        if timed_out:
            raise OperationTimeoutError('Isolate send timed out.') from None
        raise IsolateLostError('Lost the isolate while sending a frame.') from None

    def pending_read(self) -> Callable[[], Optional[bytes]]:
        """Let an upload inspect its outstanding read even after a failed send."""
        pending = self._pending

        def completed() -> Optional[bytes]:
            if pending is None or not pending.done() or pending.cancelled() or pending.exception() is not None:
                return None
            return pending.result()

        return completed

    def receive(self, timeout: float) -> Optional[bytes]:
        # A short timeout lets the caller observe cancellation or lease expiry.
        # Keep the same read in flight so a partial frame is never discarded.
        with self._lock:
            self._ensure_open()
            if self._pending is None:
                if self._direct and self._direct.stream:
                    self._pending = asyncio.run_coroutine_threadsafe(self._direct.stream.read(), self._direct.loop)
                else:
                    # Only the greeting uses the full budget here. Later reads
                    # span many short polls for cancellation and lease expiry.
                    deadline = time.perf_counter() + timeout if self._rx == 0 else None
                    self._pending = self._relay.submit(self._get, deadline)
            pending = self._pending
        try:
            timeout = self._poll(pending, timeout)
            try:
                frame = pending.result(max(timeout, 0))
            except WaitTimeout:
                return None
            except (InvalidTokenError, PermissionDeniedError):
                self.close()
                raise
            except (APIError, RuntimeError, OSError, EOFError, CancelledError, ProtocolError):
                self.close()
            else:
                self._pending = None
                return frame
        finally:
            del pending
        raise IsolateLostError('Lost the isolate while receiving a frame.') from None

    def close(self, *, wait: bool = True) -> None:
        if self._closed.is_set():
            return
        direct = None

        def shutdown() -> None:
            nonlocal direct
            with self._lock:
                self._closed.set()
                self._pending = None
                if self._direct is not None:
                    direct, self._direct = self._direct, None
            if self._udp is not None:
                self._udp.close()
            self._relay.shutdown(wait=False)

        try:
            shutdown()
        except BaseException:
            # Retry the entire handoff, including lock acquisition and
            # wakeup. A later close may already see the closed flag.
            shutdown()
            raise
        finally:
            if direct is not None:
                direct.close(wait=wait)
