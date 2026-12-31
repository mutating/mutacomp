"""Ordered DNS address failover with a preferred-address cache."""

import contextlib
import json
import os
import socket
import ssl
import tempfile
import threading
import time
from contextlib import ExitStack, suppress
from functools import partial
from pathlib import Path
from traceback import walk_tb
from typing import (
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Set,
    Tuple,
    Union,
    cast,
)
from weakref import WeakSet

import httpcore
import httpx
from httpcore._backends.sync import SyncStream

_Slot = Tuple[str, object]
AddressInfo = Tuple[int, int, int, str, Tuple[object, ...]]
Resolver = Callable[[str, int], List[AddressInfo]]
SocketOption = Union[Tuple[int, int, int], Tuple[int, int, Union[bytes, bytearray]], Tuple[int, int, None, int]]
SAFE_METHODS = frozenset(('GET', 'HEAD', 'OPTIONS', 'TRACE'))
UNSENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
RETRYABLE_STATUSES = frozenset((408, 425, 429))


SKIP_BODY_EXTENSION = 'mutacomp_skip_body'
DEADLINE_EXTENSION = 'mutacomp_deadline'
HANDOFF_EXTENSION = 'mutacomp_response_cleanup'
DEFER_FINISH_EXTENSION = 'mutacomp_defer_address_finish'
ADDRESS_FINISH_EXTENSION = 'mutacomp_address_finish'


class _ResultStream(httpx.SyncByteStream):
    """Mark an address after its response body succeeds or fails."""

    def __init__(  # noqa: PLR0913
        self, stream: httpx.SyncByteStream, finish: Optional[Callable[[bool], None]],
        *, unread_answered: Optional[bool] = False, auto_finish: bool = True,
        deadline_stream: Optional['_DeadlineStream'] = None,
        release_transport: Optional[Callable[[], None]] = None,
    ) -> None:
        self.stream = stream
        self.finish = finish
        self.unread_answered = unread_answered
        self.auto_finish = auto_finish
        self.deadline_stream = deadline_stream
        self.release_transport = release_transport
        self.started = False
        self.completed = False
        self.finished = False

    def _clear_deadline(self) -> None:
        if self.deadline_stream is not None:
            self.deadline_stream.clear()
            # A retried close may run after the pool has reused the connection.
            self.deadline_stream = None

    def _release_transport_slot(self) -> None:
        if self.release_transport is not None:
            self.release_transport()
            self.release_transport = None

    def _finish(self, answered: bool) -> None:
        if not self.finished:
            self.finished = True
            if self.finish is not None:
                self.finish(answered)

    def __iter__(self) -> Iterator[bytes]:
        self.started = True
        try:
            yield from self.stream
        except BaseException:
            self._clear_deadline()
            with suppress(Exception):
                self.stream.close()
            self._release_transport_slot()
            self._finish(False)
            raise
        self.completed = True

    def close(self) -> None:
        # Slot release may have succeeded even if HTTPX never reached httpcore.
        try:
            self._clear_deadline()
            self.stream.close()
        finally:
            self._release_transport_slot()
            if self.auto_finish:
                if self.started:
                    self._finish(self.completed)
                elif self.unread_answered is not None:
                    self._finish(self.unread_answered)


def finish_address_response(response: httpx.Response, answered: bool) -> None:
    extensions = cast(Dict[str, object], response.extensions)
    callback = cast(Optional[Callable[[bool], None]], extensions.get(ADDRESS_FINISH_EXTENSION))
    if callback is not None:
        callback(answered)


def system_resolver(host: str, port: int) -> List[AddressInfo]:
    return cast(List[AddressInfo], socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))


def default_cache_path() -> Optional[Path]:
    try:
        path = Path.home() / '.cache' / 'mutacomp' / 'addresses.json'
    except (OSError, RuntimeError, KeyError):
        return None
    return path if path.is_absolute() else None


_UNKNOWN = object()
DirtyEntry = Tuple[object, str]


class AddressCache:
    """Persist the last address that answered an HTTP request for each hostname."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self._preferred: Dict[str, str] = {}
        self._dirty: Dict[str, DirtyEntry] = {}
        self._lock = threading.Lock()
        self._pid = os.getpid()

    def _ensure_process(self) -> None:
        pid = os.getpid()
        if pid != self._pid:
            # A forked child cannot safely reuse a mutex locked by another thread.
            self._pid = pid
            self._lock = threading.Lock()

    def _read(self, path: Path) -> Tuple[bool, Dict[str, str]]:
        try:
            text = path.read_text(encoding='utf-8')
        except FileNotFoundError:
            return True, {}
        except UnicodeError:
            return True, {}
        except OSError:
            return False, {}
        try:
            content = cast(object, json.loads(text))
        except (ValueError, RecursionError):
            return True, {}
        if not isinstance(content, dict):
            return True, {}
        return True, {
            key: value for key, value in cast(Dict[object, object], content).items()
            if isinstance(key, str) and isinstance(value, str)
        }

    def _merge(self, current: Dict[str, str]) -> Dict[str, str]:
        merged = dict(current)
        for host, (base, value) in list(self._dirty.items()):
            if base is _UNKNOWN or host not in current or current.get(host) == base:
                merged[host] = value
            else:
                # Another process changed this host after our failed save.
                del self._dirty[host]
        return merged

    def preferred(self, host: str) -> Optional[str]:
        self._ensure_process()
        with self._lock:
            path = self.path
            if path is not None:
                readable, current = self._read(path)
                if readable:
                    self._preferred = self._merge(current)
            return self._preferred.get(host)

    def _remove_stale_lock(self, lock_path: Path) -> bool:  # noqa: PLR0911
        try:
            current = lock_path.stat()
        except OSError:
            return False
        if time.time() - current.st_mtime <= 5.0:
            return False
        try:
            descriptor = os.open(str(lock_path), os.O_RDONLY)
        except OSError:
            return False
        try:
            observed = os.fstat(descriptor)
            if time.time() - observed.st_mtime <= 5.0:
                return False
            same = (current.st_dev, current.st_ino) == (observed.st_dev, observed.st_ino)
        except OSError:
            return False
        finally:
            with suppress(OSError):
                os.close(descriptor)
        if not same:
            return False
        try:
            latest = lock_path.stat()
            if (latest.st_dev, latest.st_ino) != (observed.st_dev, observed.st_ino):
                return False
            lock_path.unlink()
            return True
        except OSError:
            return False

    def _acquire_lock(self, path: Path) -> Tuple[Optional[int], Path]:
        lock_path = path.with_name(path.name + '.lock')
        deadline = time.monotonic() + 1.0
        while True:
            try:
                return os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), lock_path
            except FileExistsError:
                if self._remove_stale_lock(lock_path):
                    continue
                if time.monotonic() >= deadline:
                    return None, lock_path
                time.sleep(0.01)
            except OSError:
                return None, lock_path

    def _release_lock(self, descriptor: int, lock_path: Path) -> None:
        try:
            observed = os.fstat(descriptor)
        except OSError:
            observed = None
        finally:
            with suppress(OSError):
                os.close(descriptor)
        if observed is None:
            return
        try:
            current = lock_path.stat()
        except OSError:
            return
        if (current.st_dev, current.st_ino) == (observed.st_dev, observed.st_ino):
            with suppress(OSError):
                lock_path.unlink()

    def _sync(self) -> None:
        path = self.path
        if path is None or not self._dirty:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            return
        descriptor, lock_path = self._acquire_lock(path)
        if descriptor is None:
            return
        try:
            readable, current = self._read(path)
            if not readable:
                return
            merged = self._merge(current)
            self._preferred = merged
            if merged == current:
                self._dirty.clear()
                return
            if self._save(path, merged):
                self._dirty.clear()
        finally:
            self._release_lock(descriptor, lock_path)

    def remember(self, host: str, address: str, *, persist: bool = True) -> None:
        self._ensure_process()
        with self._lock:
            path = self.path
            if path is None:
                self._preferred[host] = address
                return
            readable, current = self._read(path)
            base = current.get(host) if readable else _UNKNOWN
            self._dirty[host] = (base, address)
            self._preferred[host] = address
            if persist:
                self._sync()

    def flush(self) -> None:
        self._ensure_process()
        with self._lock:
            self._sync()

    def _save(self, path: Path, values: Dict[str, str]) -> bool:
        try:
            descriptor, temporary = tempfile.mkstemp(prefix='.addresses-', dir=str(path.parent))
            try:
                with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
                    json.dump(values, stream, sort_keys=True)
                Path(temporary).replace(path)
            finally:
                with suppress(OSError):
                    Path(temporary).unlink()
            return True
        except OSError:
            return False


def address_key(record: AddressInfo) -> str:
    return repr(record[4])


def preferred_first(records: List[AddressInfo], preferred: Optional[str]) -> List[AddressInfo]:
    if preferred is None:
        return records
    for index, record in enumerate(records):
        if record[4][0] == preferred:
            return records[index:] + records[:index]
    return records


_sockets: 'WeakSet[socket.socket]' = WeakSet()


def _close_inherited_streams() -> None:
    # A relay GET can outlive HTTPX shutdown. Its worker disappeared at
    # fork, so the child cannot rely on a final release through the pool.
    for sock in list(_sockets):
        with suppress(OSError):
            sock.close()
    _sockets.clear()


with suppress(AttributeError):
    os.register_at_fork(after_in_child=_close_inherited_streams)


class _ClientSocket(ssl.SSLSocket):
    """Register the new socket after TLS takes ownership of the descriptor."""

    def do_handshake(self, block: bool = False) -> None:
        _sockets.add(self)
        super().do_handshake(block)


class _DeadlineStream(httpcore.NetworkStream):
    """Bound each socket read for a response by the remaining body budget."""

    def __init__(self, stream: httpcore.NetworkStream) -> None:
        self.stream = stream
        self.deadline: Optional[float] = None
        self.request_written_at: Optional[float] = None

    def clear(self) -> None:
        self.deadline = None
        self.request_written_at = None

    def read(self, max_bytes: int, timeout: Optional[float] = None) -> bytes:
        if self.deadline is None and self.request_written_at is not None and timeout is not None:
            self.deadline = self.request_written_at + timeout
        if self.deadline is not None:
            remaining = self.deadline - time.perf_counter()
            if remaining <= 0:
                raise httpcore.ReadTimeout('The response body exceeded its time budget.')
            timeout = remaining if timeout is None else min(timeout, remaining)
        return self.stream.read(max_bytes, timeout)

    def write(self, buffer: bytes, timeout: Optional[float] = None) -> None:
        self.request_written_at = time.perf_counter()
        self.stream.write(buffer, timeout)

    def close(self) -> None:
        self.stream.close()

    def start_tls(
        self, ssl_context: ssl.SSLContext, server_hostname: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> httpcore.NetworkStream:
        default_socket: object = ssl.SSLSocket
        if ssl_context.sslsocket_class is default_socket:
            ssl_context.sslsocket_class = _ClientSocket
        return _DeadlineStream(self.stream.start_tls(ssl_context, server_hostname, timeout))

    def get_extra_info(self, info: str) -> object:
        return cast(object, self.stream.get_extra_info(info))


def _connection_stream(connection: object) -> Optional[httpcore.NetworkStream]:
    stream = cast(Optional[httpcore.NetworkStream], getattr(connection, '_network_stream', None))
    if stream is not None:
        return stream
    inner = cast(Optional[object], getattr(connection, '_connection', None))
    return cast(Optional[httpcore.NetworkStream], getattr(inner, '_network_stream', None))


def _response_deadline_stream(response: httpx.Response) -> Optional[_DeadlineStream]:
    stream = cast(object, response.stream)
    while True:
        if isinstance(stream, _DeadlineStream):
            return stream
        nested = cast(Optional[object], getattr(stream, '_httpcore_stream', None))
        if nested is None:
            nested = cast(Optional[object], getattr(stream, '_stream', None))
        if nested is None:
            nested = cast(Optional[object], getattr(stream, '_connection', None))
        if nested is None:
            nested = cast(Optional[object], getattr(stream, '_network_stream', None))
        if nested is None:
            return None
        stream = nested


class AddressBackend(httpcore.SyncBackend):
    """Connect a single resolved address, preserving the original hostname for TLS."""

    def __init__(self, record: AddressInfo) -> None:
        self.record = record
        super().__init__()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable[SocketOption]] = None,
    ) -> httpcore.NetworkStream:
        _ = host, port  # httpcore keeps the original hostname for TLS/SNI.
        family, socktype, protocol, _, address = self.record
        try:
            sock = socket.socket(family, socktype, protocol)
        except OSError as error:
            raise httpcore.ConnectError(str(error)) from None
        try:
            _sockets.add(sock)
            if timeout is not None:
                sock.settimeout(timeout)
            if local_address is not None:
                sock.bind((local_address, 0))
            sock.connect(address)
            for option in socket_options or ():
                sock.setsockopt(*option)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except socket.timeout as error:
            with suppress(OSError):
                sock.close()
            raise httpcore.ConnectTimeout(str(error) or 'The address connection timed out.') from None
        except OSError as error:
            with suppress(OSError):
                sock.close()
            raise httpcore.ConnectError(str(error)) from None
        except BaseException:
            with suppress(OSError):
                sock.close()
            raise
        return _DeadlineStream(SyncStream(sock))


def _close_pools(pools: List[httpx.HTTPTransport]) -> None:
    """Drain detached pools even if interrupted during the final reader's close."""
    try:
        while pools:
            with suppress(Exception):
                pools[-1].close()
            pools.pop()
    finally:
        # Detached pools have no other owner to retry an interrupted close.
        for pool in pools:
            with suppress(Exception):
                pool.close()


def release_transport_error(error: httpx.RequestError) -> None:
    """Break cycles created by HTTPX and httpcore while mapping a discarded exception."""
    # A generator context manager can retain the mapped exception through
    # its own traceback. Leave the traceback and caller frames intact.
    with suppress(Exception):  # An audit hook may forbid inspecting frames.
        for failure in (error, error.__cause__):
            if failure is not None:
                for frame, _ in walk_tb(failure.__traceback__):
                    if frame.f_code is AddressTransport._resolve.__code__:
                        return  # A caller-supplied resolver owns the rest of the stack.
                    if cast(object, frame.f_globals) is cast(object, vars(contextlib)):
                        frame.clear()


class AddressTransport(httpx.BaseTransport):
    """Try resolved addresses until one completes an HTTP response."""

    def __init__(self, cache: AddressCache, resolver: Resolver = system_resolver) -> None:
        self.cache = cache
        self.resolver = resolver
        self._closed = False
        self._transports: Dict[str, httpx.HTTPTransport] = {}
        self._active_transports: Dict[str, Set[object]] = {}
        self._evict_transports: Set[str] = set()
        self._failed: Set[Tuple[str, str]] = set()
        self._resolved: Dict[Tuple[str, int], List[AddressInfo]] = {}
        self._lock = threading.Lock()
        self._pid = os.getpid()

    def _ensure_process(self) -> None:
        pid = os.getpid()
        if pid != self._pid:
            # Pools and mutexes inherited across fork belong to the parent process.
            self._pid = pid
            self._lock = threading.Lock()
            transports = self._transports
            self._transports = {}
            for transport in transports.values():
                pool = cast(Optional[object], getattr(transport, '_pool', None))
                connections = cast(Iterable[object], getattr(pool, 'connections', ()))
                for connection in list(connections):
                    stream = _connection_stream(connection)
                    if stream is not None:
                        with suppress(Exception):
                            stream.close()
            self._active_transports = {}
            self._evict_transports = set()
            self._failed = set()
            self._resolved = {}

    def _check_open(self) -> None:
        # A relay request may still be resolving or acquiring a connection
        # when the caller closes the API. Check under the pool lock.
        if self._closed:
            raise httpx.CloseError('The address transport has closed.')

    def _transport_key(self, host: str, record: AddressInfo) -> str:
        return host + '@' + repr(record[4])

    def _resolve(self, host: str, port: int) -> List[AddressInfo]:
        self._ensure_process()
        key = (host, port)
        try:
            records = self.resolver(host, port)
        except (OSError, UnicodeError) as error:
            with self._lock:
                fallback = self._resolved.get(key)
            if fallback is not None:
                return preferred_first(list(fallback), self.cache.preferred(host))
            raise httpx.ConnectError(str(error)) from None
        if not records:
            with self._lock:
                fallback = self._resolved.get(key)
            if fallback is not None:
                return preferred_first(list(fallback), self.cache.preferred(host))
            raise httpx.ConnectError('No addresses resolved for ' + host)
        stale: List[httpx.HTTPTransport] = []
        with self._lock:
            self._check_open()
            self._resolved[key] = list(records)
            active_keys = {
                self._transport_key(resolved_host, record)
                for (resolved_host, _), resolved in self._resolved.items()
                if resolved_host == host
                for record in resolved
            }
            prefix = host + '@'
            for transport_key in list(self._transports):
                if not transport_key.startswith(prefix):
                    continue
                if transport_key in active_keys:
                    self._evict_transports.discard(transport_key)
                elif self._active_transports.get(transport_key, 0):
                    self._evict_transports.add(transport_key)
                else:
                    stale.append(self._transports.pop(transport_key))
        _close_pools(stale)
        return preferred_first(records, self.cache.preferred(host))

    def _ordered(self, host: str, port: int) -> List[AddressInfo]:
        self._ensure_process()
        records = self._resolve(host, port)
        with self._lock:
            failed = {address for failed_host, address in self._failed if failed_host == host}
        if not failed:
            return records
        available = [record for record in records if address_key(record) not in failed]
        if available:
            return available + [record for record in records if address_key(record) in failed]
        with self._lock:
            self._failed = {(failed_host, address) for failed_host, address in self._failed if failed_host != host}
        return records

    def _create_transport(self, record: AddressInfo) -> httpx.HTTPTransport:
        # httpcore 1.0.x races two unlocked reads of its keep-alive expiry deadline
        # against a concurrent request start; a free-threaded interpreter can observe
        # the deadline being cleared between the reads (encode/httpcore discussion
        # 1027). Leaving the idle timeout unset keeps the deadline unset, so the
        # expiry check short-circuits; the pool's server-disconnect detection still
        # retires connections the server closes.
        transport = httpx.HTTPTransport(trust_env=False, limits=httpx.Limits(keepalive_expiry=None))
        transport._pool._network_backend = AddressBackend(record)
        return transport

    def _acquire_transport(self, record: AddressInfo, slot: _Slot) -> httpx.HTTPTransport:
        self._ensure_process()
        key, token = slot
        # DNS refresh and shutdown must see the pool and its first user together.
        with self._lock:
            self._check_open()
            transport = self._transports.get(key)
            if transport is None:
                transport = self._create_transport(record)
                self._transports[key] = transport
            self._evict_transports.discard(key)
            self._active_transports.setdefault(key, set()).add(token)
            return transport

    def _release_transport(self, slot: _Slot) -> None:
        # Retrying an interrupted release must never consume another request's slot.
        key, token = slot
        stale: Optional[httpx.HTTPTransport] = None
        with self._lock:
            active = self._active_transports.get(key, set())
            active.discard(token)
            if not active:
                self._active_transports.pop(key, None)
                if key in self._evict_transports:
                    self._evict_transports.discard(key)
                    stale = self._transports.pop(key, None)
        if stale is not None:
            _close_pools([stale])

    def _mark_failed(self, host: str, record: AddressInfo) -> None:
        self._ensure_process()
        with self._lock:
            self._failed.add((host, address_key(record)))

    def _mark_answered(self, host: str, record: AddressInfo, *, cache: bool) -> None:
        self._ensure_process()
        with self._lock:
            self._failed.discard((host, address_key(record)))
        if cache:
            self.cache.remember(host, str(record[4][0]), persist=False)

    def _finish(self, host: str, record: AddressInfo, answered: bool, *, cache: bool) -> None:
        if answered:
            self._mark_answered(host, record, cache=cache)
        else:
            self._mark_failed(host, record)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._ensure_process()
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == 'https' else 80)
        records = self._ordered(host, port)
        if request.method in SAFE_METHODS:
            request.read()  # A safe request can be replayed after a failed address.
        extensions = cast(Dict[str, object], request.extensions)
        timeout_extension = extensions.get('timeout')
        timeout = cast(Dict[str, object], timeout_extension) if isinstance(timeout_extension, dict) else {}
        try:
            return self._attempt(request, host, records, extensions, timeout)
        finally:
            if timeout_extension is None:
                extensions.pop('timeout', None)
            else:
                extensions['timeout'] = timeout_extension

    def _attempt(  # noqa: PLR0915
        self, request: httpx.Request, host: str, records: List[AddressInfo],
        extensions: Dict[str, object], timeout: Dict[str, object],
    ) -> httpx.Response:
        def handoff(reply: httpx.Response) -> httpx.Response:
            # Keep the attempt responsible until HTTPX's caller has a closer.
            # Registering the callback can itself be interrupted.
            cleanup = extensions.pop(HANDOFF_EXTENSION, None)
            if isinstance(cleanup, ExitStack):
                # HTTPX sets is_closed before it closes the underlying stream.
                # Fall back to the stream if automatic close is interrupted.
                stream = cast(_ResultStream, reply.stream)

                def restore_stream() -> None:
                    # Drop HTTPX's response/stream cycle after both closers have run.
                    reply.stream = stream

                cleanup.callback(restore_stream)
                cleanup.callback(lambda: stream.close())
                cleanup.callback(reply.close)
            return reply

        deadline = cast(float, extensions.get(DEADLINE_EXTENSION, float('inf')))
        remaining_budget = cast(Optional[float], timeout.get('connect'))
        last_error: Optional[httpx.TransportError] = None
        last_response: Optional[httpx.Response] = None
        last_deadline_stream: Optional[_DeadlineStream] = None
        read_timeout = cast(Optional[float], timeout.get('read'))
        current_response: Optional[httpx.Response] = None
        current_slot: Optional[_Slot] = None
        try:
            for index, record in enumerate(records):
                started_at = time.perf_counter()
                # DNS and previous addresses consume the same operation budget.
                left = deadline - started_at
                if left <= 0 or (remaining_budget is not None and remaining_budget <= 0):
                    break
                if last_error is not None:
                    release_transport_error(last_error)
                    last_error = None
                attempt_timeout = dict(timeout)
                if remaining_budget is not None:
                    attempt_timeout['connect'] = remaining_budget / (len(records) - index)
                if DEADLINE_EXTENSION in extensions:
                    attempt_timeout = {k: min(cast(float, v), left) for k, v in attempt_timeout.items()}
                extensions['timeout'] = attempt_timeout
                # Own the token before registration, even if acquisition is interrupted.
                slot = current_slot = (self._transport_key(host, record), object())
                transport = self._acquire_transport(record, slot)
                try:
                    response = transport.handle_request(request)
                except httpx.TransportError as error:
                    self._release_transport(current_slot)
                    current_slot = None
                    self._mark_failed(host, record)
                    last_error = error
                    if remaining_budget is not None and isinstance(error, UNSENT_ERRORS):
                        remaining_budget -= time.perf_counter() - started_at
                    if request.method in SAFE_METHODS or isinstance(error, UNSENT_ERRORS):
                        continue
                    raise
                current_response = response
                deadline_stream = _response_deadline_stream(response)
                if deadline_stream is not None and read_timeout is not None:
                    deadline_stream.deadline = min(deadline, time.perf_counter() + read_timeout)
                retryable = response.status_code in RETRYABLE_STATUSES or response.status_code >= 500
                if retryable:
                    self._mark_failed(host, record)
                if last_response is not None:
                    with suppress(Exception):
                        last_response.close()

                def release_transport(selected: _Slot = slot) -> None:
                    self._release_transport(selected)

                success = 200 <= response.status_code < 300
                finish = None if retryable else partial(self._finish, host, record, cache=success)
                response.stream = _ResultStream(
                    cast(httpx.SyncByteStream, response.stream), finish,
                    unread_answered=bool(extensions.get(SKIP_BODY_EXTENSION)) if success else None,
                    auto_finish=not extensions.get(DEFER_FINISH_EXTENSION),
                    deadline_stream=deadline_stream, release_transport=release_transport,
                )
                current_slot = None  # The response stream now owns it.
                if finish is not None:
                    cast(Dict[str, object], response.extensions)[ADDRESS_FINISH_EXTENSION] = finish
                if not retryable or request.method not in SAFE_METHODS:
                    return handoff(response)
                # Keep the last retryable HTTP response if all later addresses fail.
                last_response, last_deadline_stream = response, deadline_stream
                current_response = None
            if last_response is not None:
                if last_error is not None:
                    release_transport_error(last_error)
                if last_deadline_stream is not None and read_timeout is not None:
                    last_deadline_stream.deadline = min(deadline, time.perf_counter() + read_timeout)
                return handoff(last_response)
            if last_error is not None:
                raise last_error
            raise httpx.ConnectTimeout('The connect budget was exhausted.')
        except BaseException:
            if current_response is not None:
                with suppress(Exception):
                    current_response.close()
            if current_slot is not None:
                self._release_transport(current_slot)
            if last_response is not None:
                with suppress(Exception):
                    last_response.close()
                    cast(_ResultStream, last_response.stream).close()
            raise
        finally:
            # A failed attempt's traceback includes this frame and the request body.
            del last_error

    def close(self) -> None:
        self._ensure_process()
        with self._lock:
            self._closed = True
            # A request already holding a pool can open its socket later.
            # Close that pool on final release, including failed requests.
            self._evict_transports.update(self._active_transports)
            idle = self._transports.keys() - self._active_transports.keys()
            transports = [self._transports.pop(key) for key in idle]
            self._resolved.clear()
            self._failed = set()
        _close_pools(transports)
        self.cache.flush()


def failover_transport(cache: AddressCache, resolver: Resolver = system_resolver) -> httpx.BaseTransport:
    return AddressTransport(cache, resolver)


_default_cache = AddressCache(default_cache_path())
