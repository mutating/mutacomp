"""Ordered DNS address failover with a preferred-address cache."""

import json
import os
import socket
import tempfile
import threading
import time
from contextlib import suppress
from pathlib import Path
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

import httpcore
import httpx
from httpcore._backends.sync import SyncStream

AddressInfo = Tuple[int, int, int, str, Tuple[object, ...]]
Resolver = Callable[[str, int], List[AddressInfo]]
SocketOption = Union[Tuple[int, int, int], Tuple[int, int, Union[bytes, bytearray]], Tuple[int, int, None, int]]
SAFE_METHODS = frozenset(('GET', 'HEAD', 'OPTIONS', 'TRACE'))
UNSENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
RETRYABLE_STATUSES = frozenset((408, 425, 429))


class _ResultStream(httpx.SyncByteStream):
    """Mark an address only after the response body is completely available."""

    def __init__(self, stream: httpx.SyncByteStream, finish: Callable[[bool], None]) -> None:
        self.stream = stream
        self.finish = finish
        self.started = False
        self.finished = False

    def _finish(self, answered: bool) -> None:
        if not self.finished:
            self.finished = True
            self.finish(answered)

    def __iter__(self) -> Iterator[bytes]:
        self.started = True
        try:
            yield from self.stream
        except BaseException:
            self._finish(False)
            raise
        self._finish(True)

    def close(self) -> None:
        try:
            self.stream.close()
        finally:
            self._finish(not self.started)


def system_resolver(host: str, port: int) -> List[AddressInfo]:
    return cast(List[AddressInfo], socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))


def default_cache_path() -> Optional[Path]:
    try:
        path = Path.home() / '.cache' / 'mutacomp' / 'addresses.json'
    except (OSError, RuntimeError, KeyError):
        return None
    return path if path.is_absolute() else None


class AddressCache:
    """Persist the last address that answered an HTTP request for each hostname."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self._preferred: Dict[str, str] = {}
        self._dirty: Dict[str, str] = {}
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

    def preferred(self, host: str) -> Optional[str]:
        with self._lock:
            path = self.path
            if path is not None:
                readable, current = self._read(path)
                if readable:
                    current.update(self._dirty)
                    self._preferred = current
            return self._preferred.get(host)

    def _acquire_lock(self, path: Path) -> Tuple[Optional[int], Path]:
        lock_path = path.with_name(path.name + '.lock')
        deadline = time.monotonic() + 1.0
        while True:
            try:
                return os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY), lock_path
            except FileExistsError:
                try:
                    if time.time() - lock_path.stat().st_mtime > 5.0:
                        lock_path.unlink()
                        continue
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    return None, lock_path
                time.sleep(0.01)
            except OSError:
                return None, lock_path

    def _release_lock(self, descriptor: int, lock_path: Path) -> None:
        os.close(descriptor)
        with suppress(OSError):
            lock_path.unlink()

    def remember(self, host: str, address: str) -> None:
        with self._lock:
            path = self.path
            if path is None:
                self._preferred[host] = address
                return
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                self._preferred[host] = address
                self._dirty[host] = address
                return
            descriptor, lock_path = self._acquire_lock(path)
            if descriptor is None:
                self._preferred[host] = address
                self._dirty[host] = address
                return
            try:
                readable, current = self._read(path)
                if not readable:
                    self._preferred[host] = address
                    self._dirty[host] = address
                    return
                current.update(self._dirty)
                if current.get(host) == address and not self._dirty:
                    self._preferred = current
                    return
                current[host] = address
                self._preferred = current
                if self._save(path, current):
                    self._dirty.clear()
                else:
                    self._dirty[host] = address
            finally:
                self._release_lock(descriptor, lock_path)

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
        connected = False
        try:
            if timeout is not None:
                sock.settimeout(timeout)
            if local_address is not None:
                sock.bind((local_address, 0))
            sock.connect(address)
            for option in socket_options or ():
                sock.setsockopt(*option)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connected = True
        except socket.timeout as error:
            raise httpcore.ConnectTimeout(str(error) or 'The address connection timed out.') from None
        except OSError as error:
            raise httpcore.ConnectError(str(error)) from None
        finally:
            if not connected:
                sock.close()
        return SyncStream(sock)


class AddressTransport(httpx.BaseTransport):
    """Try resolved addresses until one completes an HTTP response."""

    def __init__(self, cache: AddressCache, resolver: Resolver = system_resolver) -> None:
        self.cache = cache
        self.resolver = resolver
        self._transports: Dict[str, httpx.HTTPTransport] = {}
        self._failed: Set[Tuple[str, str]] = set()
        self._resolved: Dict[Tuple[str, int], List[AddressInfo]] = {}
        self._lock = threading.Lock()

    def _resolve(self, host: str, port: int) -> List[AddressInfo]:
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
        with self._lock:
            self._resolved[key] = list(records)
        return preferred_first(records, self.cache.preferred(host))

    def _ordered(self, host: str, port: int) -> List[AddressInfo]:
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

    def _transport(self, record: AddressInfo, host: str) -> httpx.HTTPTransport:
        key = host + '@' + repr(record[4])
        with self._lock:
            transport = self._transports.get(key)
            if transport is None:
                transport = httpx.HTTPTransport(trust_env=False)
                transport._pool._network_backend = AddressBackend(record)
                self._transports[key] = transport
            return transport

    def _mark_failed(self, host: str, record: AddressInfo) -> None:
        with self._lock:
            self._failed.add((host, address_key(record)))

    def _mark_answered(self, host: str, record: AddressInfo) -> None:
        with self._lock:
            self._failed.discard((host, address_key(record)))
        self.cache.remember(host, str(record[4][0]))

    def _finish(self, host: str, record: AddressInfo, answered: bool) -> None:
        if answered:
            self._mark_answered(host, record)
        else:
            self._mark_failed(host, record)

    def handle_request(self, request: httpx.Request) -> httpx.Response:  # noqa: PLR0915
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == 'https' else 80)
        records = self._ordered(host, port)
        if request.method in SAFE_METHODS:
            request.read()  # A safe request can be replayed after a failed address.
        extensions = cast(Dict[str, object], request.extensions)
        timeout_extension = extensions.get('timeout')
        timeout = cast(Dict[str, object], timeout_extension) if isinstance(timeout_extension, dict) else {}
        connect_budget = cast(Optional[float], timeout.get('connect'))
        remaining_budget = connect_budget
        last_error: Optional[httpx.TransportError] = None
        last_response: Optional[httpx.Response] = None
        try:
            for index, record in enumerate(records):
                started_at = time.perf_counter()
                if remaining_budget is not None:
                    if remaining_budget <= 0:
                        break
                    attempt_timeout = dict(timeout)
                    attempt_timeout['connect'] = remaining_budget / (len(records) - index)
                    extensions['timeout'] = attempt_timeout
                try:
                    response = self._transport(record, host).handle_request(request)
                except httpx.TransportError as error:
                    self._mark_failed(host, record)
                    last_error = error
                    if remaining_budget is not None and isinstance(error, UNSENT_ERRORS):
                        remaining_budget -= time.perf_counter() - started_at
                    if request.method in SAFE_METHODS or isinstance(error, UNSENT_ERRORS):
                        continue
                    raise
                if not 200 <= response.status_code < 300:
                    if response.status_code in RETRYABLE_STATUSES or response.status_code >= 500:
                        self._mark_failed(host, record)
                        if last_response is not None:
                            last_response.close()
                        last_response = response
                        if request.method in SAFE_METHODS:
                            continue
                        return response
                    if last_response is not None:
                        last_response.close()
                    return response
                if last_response is not None:
                    last_response.close()
                def finish(answered: bool, selected: AddressInfo = record) -> None:
                    self._finish(host, selected, answered)

                response.stream = _ResultStream(cast(httpx.SyncByteStream, response.stream), finish)
                return response
            if last_response is not None:
                return last_response
            if last_error is not None:
                raise last_error
            raise httpx.ConnectTimeout('The connect budget was exhausted.')
        finally:
            if timeout_extension is None:
                extensions.pop('timeout', None)
            else:
                extensions['timeout'] = timeout_extension

    def close(self) -> None:
        with self._lock:
            transports = list(self._transports.values())
            self._transports.clear()
            self._resolved.clear()
        for transport in transports:
            transport.close()


def failover_transport(cache: AddressCache, resolver: Resolver = system_resolver) -> httpx.BaseTransport:
    return AddressTransport(cache, resolver)


_default_cache = AddressCache(default_cache_path())
