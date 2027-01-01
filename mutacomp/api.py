"""Bounded synchronous transport with explicit idempotency and no credential redirects."""

import os
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
from typing import (
    Dict,
    Iterator,
    List,
    Literal,
    Mapping,
    Optional,
    Union,
    cast,
)
from urllib.parse import urlsplit, urlunsplit

import httpx

from mutacomp.addresses import (
    DEADLINE_EXTENSION,
    DEFER_FINISH_EXTENSION,
    HANDOFF_EXTENSION,
    SKIP_BODY_EXTENSION,
    UNSENT_ERRORS,
    AddressCache,
    Resolver,
    _default_cache,
    failover_transport,
    finish_address_response,
    release_transport_error,
    system_resolver,
)
from mutacomp.errors import (
    APIError,
    InvalidTokenError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    UnconfirmedResponseError,
)
from mutacomp.protocol import (
    JSON_BYTES,
    array_value,
    decode_json,
    object_value,
    text,
    when,
)
from mutacomp.settings import Settings


@dataclass
class RelayDelivery:
    """One relay frame may have reached the server on an earlier HTTP attempt."""

    uncertain: bool = False
    in_flight: bool = False

    def failed(self, error: Union[httpx.RequestError, ServerUnavailableError]) -> None:
        # A full queue rejects a frame before inserting it. Neither that
        # nor an unavailable connection resolves a previous lost reply.
        if isinstance(error, ServerUnavailableError):
            self.uncertain |= error.status_code != 429
        elif not isinstance(error, UNSENT_ERRORS):
            self.uncertain = True
        self.in_flight = False


@dataclass(frozen=True)
class Reply:
    content: bytes
    headers: Mapping[str, str]
    sent_at: float
    status_code: int = 200

    def value(self) -> object:
        try:
            return decode_json(self.content)
        except (ValueError, RecursionError):
            raise ProtocolError('The API returned invalid JSON.') from None

    def mapping(self) -> Dict[str, object]:
        return object_value(self.value())

    def array(self) -> List[object]:
        return array_value(self.value())

    def deadline(self, expiry: datetime) -> float:
        # Date can be rounded and cached. Anchor the API's precise remaining
        # lifetime to request start so network delay never extends the lease.
        sampled = when(self.headers.get('x-isolate-server-time'))
        return self.sent_at + (expiry - sampled).total_seconds()


def _reservation_delay(response: httpx.Response) -> float:
    """A replacement can reach the owner quota while DELETE is pending."""
    seconds: str = response.headers.get('Retry-After', '')
    return float(seconds) if seconds.isascii() and seconds.isdecimal() else 0.0


def _discard_attempt(error: Union[httpx.RequestError, ServerUnavailableError]) -> Optional[int]:
    """Keep the status for retries without retaining a frame via HTTPX's exception chain."""
    if isinstance(error, ServerUnavailableError):
        return error.status_code
    release_transport_error(error)
    return None


class API:
    def __init__(self, settings: Settings, credential: str, *, resolver: Resolver = system_resolver, cache: Optional[AddressCache] = None) -> None:
        self.settings = settings
        self._credential = credential
        self.base_url = settings.api_url.rstrip('/')
        parsed = urlsplit(self.base_url)
        self.health_url = urlunsplit((parsed.scheme, parsed.netloc, '/health/ready', '', ''))
        transport = failover_transport(cache if cache is not None else _default_cache, resolver)
        self._client = httpx.Client(timeout=float(settings.request_timeout), follow_redirects=False, trust_env=False, transport=transport)
        self._pid = os.getpid()

    def _ensure_process(self) -> None:
        pid = os.getpid()
        if pid != self._pid:
            # A forked child cannot safely reuse the cookie jar lock inherited from the parent.
            self._client.cookies = httpx.Cookies()
            self._pid = pid

    def close(self) -> None:
        self._client.close()

    @contextmanager
    def _response(self, request: httpx.Request) -> Iterator[httpx.Response]:
        # Give the transport ownership of cleanup before HTTPX handles cookies.
        extensions = cast(Dict[str, object], request.extensions)
        with ExitStack() as cleanup:
            extensions[HANDOFF_EXTENSION] = cleanup
            response = self._client.send(request, stream=True)
            if HANDOFF_EXTENSION in extensions:  # Other transports do not register cleanup.
                cleanup.callback(response.close)
            yield response

    def _headers(self, authenticated: bool, key: Optional[str], content: Optional[bytes], body: str) -> Dict[str, str]:
        headers = {'Authorization': 'Bearer ' + self._credential} if authenticated else {}
        if key is not None:
            headers['Idempotency-Key'] = key
        if content is not None:
            headers['Content-Type'] = 'application/octet-stream'
        if body != 'required':
            headers['Connection'] = 'close'  # A response with an unread body cannot reuse the connection.
        return headers

    def request(self, method: str, path: str, *, payload: Optional[Dict[str, object]] = None, content: Optional[bytes] = None, key: Optional[str] = None, attempts: Optional[int] = None, raw: bool = False, authenticated: bool = True, body: Literal['required', 'skip'] = 'required', deadline: Optional[float] = None, delivery: Optional[RelayDelivery] = None) -> Reply:  # noqa: PLR0913
        self._ensure_process()
        url = self.base_url + '/' + path if authenticated else self.health_url
        headers = self._headers(authenticated, key, content, body)
        attempt_limit = self.settings.retry_attempts if attempts is None else attempts
        last_status: Optional[int] = None
        for attempt in range(1, attempt_limit + 1):
            # HTTPX serializes the body before the request can reach the transport.
            request = self._client.build_request(method, url, headers=headers, json=payload, content=content)
            extensions = cast(Dict[str, object], request.extensions)
            limits = cast(Dict[str, float], extensions['timeout'])
            if raw:
                # An empty relay GET can wait one second before sending headers.
                # Keep the configured timeout for network overhead and body reads.
                limits['read'] = float(self.settings.request_timeout) + 1.0
            extensions[DEFER_FINISH_EXTENSION] = True
            if body == 'skip':
                extensions[SKIP_BODY_EXTENSION] = True
            # Publish before the last deadline check. While the worker is
            # between attempts the caller can time out without a live POST.
            if delivery is not None:
                delivery.in_flight = True
            sent_at = time.perf_counter()
            if deadline is not None:
                left = deadline - sent_at
                if left <= 0:
                    # An unconfirmed POST must keep its key across the error boundary.
                    if key is not None:
                        raise ServerUnavailableError('Reservation timed out.', last_status, key)
                    raise OperationTimeoutError('The operation exceeded its time budget.')
                extensions[DEADLINE_EXTENSION] = deadline
                extensions['timeout'] = {name: min(limit, left) for name, limit in limits.items()}
            retry_after = 0.0
            try:
                with self._response(request) as response:
                    headers_at = time.perf_counter()
                    if path == 'isolates' and deadline is not None and response.status_code == 429:
                        retry_after = _reservation_delay(response)
                    self._check_response(response, key)
                    limit = JSON_BYTES + 1 if raw else self.settings.max_response_bytes
                    data = self._read_reply(response, headers_at, None if body == 'skip' else limit, key)
                    return Reply(data, dict(response.headers), sent_at, response.status_code)
            except (httpx.RequestError, ServerUnavailableError) as error:
                if delivery is not None:
                    delivery.failed(error)
                if attempt == attempt_limit:
                    if isinstance(error, ServerUnavailableError):
                        raise error from None
                    raise ServerUnavailableError('Could not confirm the API request.', idempotency_key=key) from None
                last_status = _discard_attempt(error)
                delay = min(float(self.settings.retry_backoff) * 2.0 ** (attempt - 1), float(self.settings.request_timeout))
                if deadline is not None:
                    delay = min(max(delay, retry_after), max(0.0, deadline - time.perf_counter()))
                time.sleep(delay)
        raise AssertionError('Invalid attempt limit')  # pragma: no cover

    @staticmethod
    def _check_response(response: httpx.Response, key: Optional[str]) -> None:
        status = response.status_code
        if status == 401:
            raise InvalidTokenError('The API rejected the token.', status)
        if status == 403:
            raise PermissionDeniedError('The token lacks the required permissions.', status)
        if status in (408, 425, 429) or status >= 500:
            raise ServerUnavailableError('The API is temporarily unavailable.', status, key)
        if not 200 <= status < 300:
            raise APIError(f'Mutating Compute API returned HTTP {status}.', status, key)

    def _read_reply(self, response: httpx.Response, headers_at: float, limit: Optional[int], key: Optional[str] = None) -> bytes:
        if limit is None:  # The caller only needs confirmation and headers.
            finish_address_response(response, True)
            return b''
        try:
            with BytesIO() as data:
                for chunk in response.iter_bytes():
                    if time.perf_counter() - headers_at > self.settings.request_timeout:
                        raise ServerUnavailableError('The API response exceeded its time budget.', idempotency_key=key)
                    data.write(chunk)
                    if data.tell() > limit:
                        message = 'The API response exceeds the configured size limit.'
                        if key is not None:
                            raise UnconfirmedResponseError(message, response.status_code, key)
                        raise ProtocolError(message)
                if time.perf_counter() - headers_at > self.settings.request_timeout:
                    raise ServerUnavailableError('The API response exceeded its time budget.', idempotency_key=key)
                body = data.getvalue()
        except BaseException:
            finish_address_response(response, False)
            raise
        finish_address_response(response, True)
        return body

    def check(self) -> None:
        payload = self.request('GET', 'auth/check').mapping()
        scopes = {text(item) for item in array_value(payload.get('scopes'))}
        if payload.get('valid') is not True or not {'read', 'execute'} <= scopes:
            raise ProtocolError('The API did not confirm both read and execute permissions.')
