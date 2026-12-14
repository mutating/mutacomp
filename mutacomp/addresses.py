"""Ordered DNS address failover with a preferred-address cache."""

import json
import os
import socket
import tempfile
import threading
import time
from contextlib import suppress
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple, Union, cast

import httpcore
import httpx
from httpcore._backends.sync import SyncStream

AddressInfo = Tuple[int, int, int, str, Tuple[object, ...]]
Resolver = Callable[[str, int], List[AddressInfo]]
SocketOption = Union[Tuple[int, int, int], Tuple[int, int, Union[bytes, bytearray]], Tuple[int, int, None, int]]


def system_resolver(host: str, port: int) -> List[AddressInfo]:
    return cast(List[AddressInfo], socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))


def default_cache_path() -> Path:
    return Path.home() / '.cache' / 'mutacomp' / 'addresses.json'


class AddressCache:
    """Persist the last address that accepted a connection for each endpoint."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self._preferred: Dict[str, str] = {}
        self._loaded = False
        self._lock = threading.Lock()

    def _key(self, host: str, port: int) -> str:
        return host + ':' + str(port)

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if self.path is None:
            return
        try:
            content = cast(object, json.loads(self.path.read_text(encoding='utf-8')))
        except (OSError, ValueError):
            return
        if isinstance(content, dict):
            self._preferred = {
                key: value for key, value in cast(Dict[object, object], content).items()
                if isinstance(key, str) and isinstance(value, str)
            }

    def preferred(self, host: str, port: int) -> Optional[str]:
        with self._lock:
            self._load()
            return self._preferred.get(self._key(host, port))

    def remember(self, host: str, port: int, address: str) -> None:
        key = self._key(host, port)
        with self._lock:
            self._load()
            if self._preferred.get(key) == address:
                return
            self._preferred[key] = address
            self._save()

    def _save(self) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix='.addresses-', dir=str(self.path.parent))
            try:
                with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
                    json.dump(self._preferred, stream, sort_keys=True)
                Path(temporary).replace(self.path)
            finally:
                with suppress(OSError):
                    Path(temporary).unlink()
        except OSError:
            pass


def preferred_first(records: List[AddressInfo], preferred: Optional[str]) -> List[AddressInfo]:
    if preferred is None:
        return records
    for index, record in enumerate(records):
        if record[4][0] == preferred:
            return records[index:] + records[:index]
    return records


class FailoverBackend(httpcore.SyncBackend):
    """Try all DNS addresses, starting with the last one that connected."""

    def __init__(self, cache: AddressCache, resolver: Resolver = system_resolver) -> None:
        self.cache = cache
        self.resolver = resolver
        super().__init__()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Iterable[SocketOption]] = None,
    ) -> httpcore.NetworkStream:
        try:
            records = self.resolver(host, port)
        except OSError as error:
            raise httpcore.ConnectError(str(error)) from None
        if not records:
            raise httpcore.ConnectError('No addresses resolved for ' + host)
        records = preferred_first(records, self.cache.preferred(host, port))
        deadline = None if timeout is None else time.perf_counter() + timeout
        failure: Optional[Exception] = None
        for index, record in enumerate(records):
            family, socktype, protocol, _, address = record
            attempt_timeout: Optional[float] = None
            if deadline is not None:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    break
                attempt_timeout = remaining / (len(records) - index)
            sock = socket.socket(family, socktype, protocol)
            connected = False
            try:
                if attempt_timeout is not None:
                    sock.settimeout(attempt_timeout)
                if local_address is not None:
                    sock.bind((local_address, 0))
                sock.connect(address)
                for option in socket_options or ():
                    sock.setsockopt(*option)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                connected = True
            except socket.timeout as error:
                failure = httpcore.ConnectTimeout(str(error) or 'The address connection timed out.')
            except OSError as error:
                failure = httpcore.ConnectError(str(error))
            finally:
                if not connected:
                    sock.close()
            if connected:
                self.cache.remember(host, port, str(address[0]))
                return SyncStream(sock)
        if failure is None:
            failure = httpcore.ConnectTimeout('The connect budget was exhausted.')
        raise failure


def failover_transport(cache: AddressCache, resolver: Resolver = system_resolver) -> httpx.BaseTransport:
    transport = httpx.HTTPTransport(trust_env=False)
    transport._pool._network_backend = FailoverBackend(cache, resolver)
    return transport


_default_cache = AddressCache(default_cache_path())
