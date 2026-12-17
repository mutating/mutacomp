"""Bounded synchronous transport with explicit idempotency and no credential redirects."""

import hashlib
import json
import os
import time
from contextlib import closing
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import (
    Callable,
    Dict,
    List,
    Literal,
    Mapping,
    NoReturn,
    Optional,
    Tuple,
    cast,
)
from urllib.parse import urlsplit, urlunsplit

import httpx

from mutacomp.addresses import (
    DEFER_FINISH_EXTENSION,
    SKIP_BODY_EXTENSION,
    AddressCache,
    Resolver,
    _default_cache,
    failover_transport,
    finish_address_response,
    system_resolver,
)
from mutacomp.errors import (
    APIError,
    InvalidTokenError,
    IsolateLostError,
    IsolateUnavailableError,
    MutacompError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    _LeaseStateUnconfirmedError,
    _LossEvidence,
    _RejectedLease,
)
from mutacomp.protocol import (
    array_value,
    identifier,
    isolate_failure,
    object_value,
    text,
    when,
)
from mutacomp.settings import Settings

AGENT_NOT_ACCEPTING_WORK = 'Agent is not accepting work'
COMMAND_QUOTA_EXCEEDED = 'Pending command quota exceeded'
ISOLATE_CONFLICT_DETAILS = {
    'renew': ('Isolate is no longer renewable',),
    'commands': ('Isolate is not ready', COMMAND_QUOTA_EXCEEDED),
    'snapshots': ('Isolate is not ready', AGENT_NOT_ACCEPTING_WORK),
}


def _constant(_value: str) -> NoReturn:
    raise ValueError('Non-finite JSON constant.')


@dataclass(frozen=True)
class ServerClock:
    date: datetime
    sent_at: float
    received_at: float
    _event_anchor: Optional['ServerClock'] = None

    def deadline_bounds(self, expiry: datetime) -> Tuple[float, float]:
        try:
            # An HTTP Date has one-second resolution.
            earliest = self.sent_at + (expiry - (self.date + timedelta(seconds=1))).total_seconds()
            latest = self.received_at + (expiry - self.date).total_seconds()
        except OverflowError:
            raise ProtocolError('Invalid HTTP server date.') from None
        return earliest, latest

    def shows_live_lease(self, expiry: datetime, *, at: Optional[float] = None) -> bool:
        return self.observation_bounds(expiry)[0] > (self.received_at if at is None else at)

    def observation_bounds(self, event: datetime) -> Tuple[float, float]:
        # Uvicorn can reuse a rounded Date until the next one-second update.
        earliest, latest = self.deadline_bounds(event)
        return earliest - 1, latest

    def follows(self, earlier: 'ServerClock') -> bool:
        anchor = earlier._event_anchor or earlier
        return self.date >= earlier.date and self.received_at >= anchor.observation_bounds(self.date)[0]

    def event_upper_bound(self, event: datetime) -> float:
        return (self._event_anchor or self).deadline_bounds(event)[1]

    def with_earlier_observation(self, earlier: 'ServerClock') -> 'ServerClock':
        if self.follows(earlier) and earlier.event_upper_bound(self.date) < self.received_at:
            return replace(self, _event_anchor=earlier._event_anchor or earlier)
        return self


@dataclass(frozen=True)
class Reply:
    content: bytes
    headers: Mapping[str, str]
    # Use the lease's high-resolution clock so nearby HTTP events can be ordered on Windows.
    sent_at: float
    received_at: float
    headers_at: float
    first_possible_send_at: float

    def value(self) -> object:
        try:
            return cast(object, json.loads(self.content, parse_constant=_constant))
        except (ValueError, RecursionError):
            raise ProtocolError('The API returned invalid JSON.') from None

    def mapping(self) -> Dict[str, object]:
        return object_value(self.value())

    def array(self) -> List[object]:
        return array_value(self.value())

    def server_date(self) -> Optional[datetime]:
        date_header = self.headers.get('date')
        if not date_header:
            return None
        try:
            date = parsedate_to_datetime(date_header)
            if date.tzinfo is None:
                raise ValueError('Missing timezone.')
            return date
        except (ValueError, TypeError, IndexError, OverflowError):
            raise ProtocolError('Invalid HTTP server date.') from None

    def server_clock(self) -> Optional[ServerClock]:
        date = self.server_date()
        return None if date is None else ServerClock(date, self.sent_at, self.received_at)

    def event_observed_by(self, value: object, earlier_clock: Optional[ServerClock]) -> float:
        if value is None:
            return self.headers_at
        try:
            event = when(value)
            clock = self.server_clock()
            latest = self.headers_at if clock is None else min(self.headers_at, clock.event_upper_bound(event))
            if earlier_clock is not None:
                if clock is not None and not clock.follows(earlier_clock):
                    return self.headers_at  # The new clock regressed or advanced too far to link the observations.
                # A cached Date on the new receipt can give a loose upper bound without refuting the earlier one.
                latest = min(latest, earlier_clock.event_upper_bound(event))
            return latest
        except ProtocolError:
            return self.headers_at

    def _local_deadline(self, expiry: datetime) -> float:
        now = time.perf_counter()
        return now + (expiry - datetime.now(timezone.utc)).total_seconds()

    def deadline(self, expiry: datetime) -> float:
        clock = self.server_clock()
        if clock is not None:
            return clock.deadline_bounds(expiry)[0]
        return self._local_deadline(expiry)

    def watchdog_deadline(self, expiry: datetime) -> float:
        clock = self.server_clock()
        if clock is not None:
            return clock.deadline_bounds(expiry)[1]
        return self._local_deadline(expiry)


@dataclass(frozen=True)
class ObservedExpiry:
    expires_at: datetime
    request_sent_at: float
    confirmed_by_rejection: bool = False
    rejected_lease: Optional[_RejectedLease] = None


@dataclass(frozen=True)
class IsolateObservation:
    reply: Reply
    status: str
    loss: Optional[IsolateLostError]
    expires_at: Optional[datetime]
    expiry: Optional[ObservedExpiry]
    reported_failure: bool
    destroyed_at: object
    reported_expiry: object
    renewed: bool = False
    lease_live: bool = False

    @property
    def has_failed(self) -> bool:
        # Deleting a failed isolate leaves the original error on its record.
        return self.status == 'failed' or (self.reported_failure and self.status in ('destroying', 'destroyed'))

    def loss_before_delete(self, sent_at: Optional[float], earlier_clock: Optional[ServerClock], *, was_ready: bool) -> Optional[IsolateLostError]:
        loss = self.loss
        if loss is None:
            return IsolateLostError('The API reports that the active isolate failed.') if was_ready and self.has_failed else None
        if loss._evidence != _LossEvidence.UNATTRIBUTED_DESTRUCTION:
            return loss
        if sent_at is None or self.reply.event_observed_by(self.destroyed_at, earlier_clock) < sent_at:
            loss._evidence = _LossEvidence.CONFIRMED_ISOLATE_LOSS
            return loss
        return None

    def reports_other_lease(self, previous_expiry: Optional[datetime]) -> bool:
        try:
            return when(self.reported_expiry) != previous_expiry
        except ProtocolError:
            return False

    def resolve_inferred_expiry(self, previous_expiry: Optional[datetime], *, was_ready: bool) -> Optional[IsolateUnavailableError]:
        if self.has_failed and self.reported_failure and not was_ready:
            return IsolateUnavailableError('The remote isolate could not be provisioned.')
        if self.reports_other_lease(previous_expiry):
            return _LeaseStateUnconfirmedError('The retired isolate had a different lease expiry.')
        return None


def _observe_active_lease(reply: Reply, expires_at: datetime, status: str, rejected_lease: Optional[_RejectedLease]) -> Tuple[Optional[ObservedExpiry], bool]:
    candidate: Optional[ObservedExpiry] = None
    if rejected_lease is not None and rejected_lease.expires_at is not None and (rejected_lease.action == 'renew' or status == 'ready'):
        # A same-lease rejection in an eligible state proves expiry even when the cached Date lags the check.
        if expires_at == rejected_lease.expires_at:
            return ObservedExpiry(expires_at, reply.sent_at, confirmed_by_rejection=True), False
        if expires_at > rejected_lease.expires_at:
            candidate = ObservedExpiry(expires_at, reply.sent_at, rejected_lease=rejected_lease)
    clock = reply.server_clock()
    if clock is not None:
        if expires_at <= clock.date:
            return ObservedExpiry(expires_at, reply.sent_at), False
        if clock.shows_live_lease(expires_at):
            return None, True
    return candidate, False


def isolate_observation(reply: Reply, payload: Dict[str, object], *, rejected_lease: Optional[_RejectedLease] = None) -> IsolateObservation:
    status = text(payload.get('status'))
    reason = payload.get('error')
    reported_failure = isinstance(reason, str) and bool(reason)
    retired = status in ('destroying', 'destroyed')
    loss = isolate_failure(reason) if retired or status == 'failed' else None
    if retired and not reported_failure:
        loss = IsolateLostError('The API reports that the isolate is being destroyed or has been destroyed.')
        loss._evidence = _LossEvidence.UNATTRIBUTED_DESTRUCTION
    reported_expiry = payload.get('expires_at')
    expires_at = when(reported_expiry) if status in ('provisioning', 'ready') else None
    expiry, lease_live = (None, False) if expires_at is None else _observe_active_lease(reply, expires_at, status, rejected_lease)
    return IsolateObservation(
        reply, status, loss, expires_at, expiry, reported_failure,
        payload.get('destroyed_at'), reported_expiry, lease_live=lease_live,
    )


class _IsolateStateConflictError(APIError):
    """The API explicitly rejected work on the current state of an isolate."""

    def __init__(self, detail: str, key: Optional[str]) -> None:
        super().__init__('Mutating Compute API returned HTTP 409.', 409, key)
        self.requires_live_lease = detail != AGENT_NOT_ACCEPTING_WORK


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

    def request(self, method: str, path: str, *, payload: Optional[Dict[str, object]] = None, content: Optional[bytes] = None, key: Optional[str] = None, attempts: Optional[int] = None, raw: bool = False, authenticated: bool = True, isolate_conflict_details: Tuple[str, ...] = (), body: Literal['required', 'optional', 'skip'] = 'required', on_possible_send: Optional[Callable[[Optional[float]], None]] = None) -> Reply:  # noqa: PLR0913, PLR0915
        self._ensure_process()
        url = self.base_url + '/' + path if authenticated else self.health_url
        headers = {'Authorization': 'Bearer ' + self._credential} if authenticated else {}
        if key is not None:
            headers['Idempotency-Key'] = key
        if content is not None:
            headers['Content-Type'] = 'application/octet-stream'
        if body != 'required':
            headers['Connection'] = 'close'  # A response with an unread body cannot reuse the connection.
        attempt_limit = self.settings.retry_attempts if attempts is None else attempts
        attempt = 1
        earlier_send: Optional[float] = None
        while True:
            # HTTPX serializes the body before the request can reach the transport.
            request = self._client.build_request(method, url, headers=headers, json=payload, content=content)
            extensions = cast(Dict[str, object], request.extensions)
            extensions[DEFER_FINISH_EXTENSION] = True
            if body == 'skip':
                extensions[SKIP_BODY_EXTENSION] = True
            sent_at = time.perf_counter()
            first_possible_send = earlier_send if earlier_send is not None else sent_at
            if on_possible_send is not None:
                on_possible_send(first_possible_send)
            try:
                with closing(self._client.send(request, stream=True)) as response:
                    headers_at = time.perf_counter()
                    receipt = Reply(b'', dict(response.headers), sent_at, headers_at, headers_at, first_possible_send)
                    self._check_response(response, receipt, key, isolate_conflict_details)
                    if body == 'skip':
                        finish_address_response(response, True)
                        return receipt
                    limit = self.settings.max_artifact_bytes if raw else self.settings.max_response_bytes
                    try:
                        return self._read_reply(response, receipt, limit, key)
                    except (httpx.RequestError, ProtocolError, ServerUnavailableError):
                        if body == 'required':
                            raise
                    return receipt
            except (httpx.RequestError, ServerUnavailableError) as error:
                if not isinstance(error, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)):
                    earlier_send = first_possible_send
                if on_possible_send is not None:
                    on_possible_send(earlier_send)
                failure = error if isinstance(error, ServerUnavailableError) else ServerUnavailableError('Could not confirm the API request.', idempotency_key=key)
                if attempt == attempt_limit:
                    failure._from_operation = True
                    failure._attempt_count = attempt
                    failure._possibly_sent_at = earlier_send
                    raise failure from None
                time.sleep(min(float(self.settings.retry_backoff) * 2.0 ** (attempt - 1), float(self.settings.request_timeout)))
                attempt += 1
            except APIError as error:
                error._from_operation = True
                error._attempt_count = attempt
                error._earlier_attempt_uncertain = earlier_send is not None
                error._possibly_sent_at = (
                    earlier_send if error.status_code in (401, 403, 404) or isinstance(error, _IsolateStateConflictError)
                    else first_possible_send
                )
                if on_possible_send is not None:
                    on_possible_send(error._possibly_sent_at)
                raise

    def _check_response(self, response: httpx.Response, receipt: Reply, key: Optional[str], isolate_conflict_details: Tuple[str, ...]) -> None:
        status = response.status_code
        if status == 401:
            raise InvalidTokenError('The API rejected the token.', status)
        if status == 403:
            raise PermissionDeniedError('The token lacks the required permissions.', status)
        if status in (408, 425, 429) or status >= 500:
            raise ServerUnavailableError('The API is temporarily unavailable.', status, key)
        if not 200 <= status < 300:
            error = APIError(f'Mutating Compute API returned HTTP {status}.', status, key)
            if status == 409 and isolate_conflict_details:
                detail = self._conflict_detail(response, receipt, isolate_conflict_details)
                if detail == COMMAND_QUOTA_EXCEEDED:
                    error._command_quota_exceeded = True
                elif detail is not None:
                    raise _IsolateStateConflictError(detail, key)
            raise error

    def _read_reply(self, response: httpx.Response, receipt: Reply, limit: int, key: Optional[str] = None) -> Reply:
        try:
            data = bytearray()
            for chunk in response.iter_bytes():
                if time.perf_counter() - receipt.headers_at > self.settings.request_timeout:
                    raise ServerUnavailableError('The API response exceeded its time budget.', idempotency_key=key)
                data.extend(chunk)
                if len(data) > limit:
                    raise ProtocolError('The API response exceeds the configured size limit.')
            if time.perf_counter() - receipt.headers_at > self.settings.request_timeout:
                raise ServerUnavailableError('The API response exceeded its time budget.', idempotency_key=key)
        except BaseException:
            finish_address_response(response, False)
            raise
        finish_address_response(response, True)
        return replace(receipt, content=bytes(data), received_at=time.perf_counter())

    def _conflict_detail(self, response: httpx.Response, receipt: Reply, details: Tuple[str, ...]) -> Optional[str]:
        try:
            reply = self._read_reply(response, receipt, self.settings.max_response_bytes)
            detail = reply.mapping().get('detail')
            return detail if isinstance(detail, str) and detail in details else None
        except (httpx.RequestError, ProtocolError, ServerUnavailableError):
            return None

    def request_on_isolate(  # noqa: PLR0913
        self, isolate_id: str, action: str, *, payload: Optional[Dict[str, object]] = None,
        key: Optional[str] = None, attempts: Optional[int] = None, on_possible_send: Optional[Callable[[Optional[float]], None]] = None,
    ) -> Reply:
        # The server checks the idempotency record before rejecting command or snapshot creation.
        return self.request(
            'POST', f'isolates/{isolate_id}/{action}', payload=payload, key=key, attempts=attempts,
            isolate_conflict_details=ISOLATE_CONFLICT_DETAILS[action], on_possible_send=on_possible_send,
        )

    def inspect_isolate_loss(self, isolate_id: str, *, rejected_lease: Optional[_RejectedLease] = None) -> IsolateObservation:
        reply = self.request('GET', 'isolates/' + isolate_id)
        return self._isolate_observation(reply, isolate_id, rejected_lease)

    def delete_isolate(self, isolate_id: str, *, inspect: bool) -> Tuple[Reply, Optional[IsolateObservation]]:
        reply = self.request('DELETE', 'isolates/' + isolate_id, body='optional' if inspect else 'skip')
        if not reply.content:
            return reply, None
        try:
            observation = self._isolate_observation(reply, isolate_id, None)
        except ProtocolError:
            return reply, None  # Only the successful deletion response code is required.
        return reply, observation if observation.status in ('destroying', 'destroyed') else None

    def verify_expiry(self, isolate_id: str, expiry: datetime) -> IsolateObservation:
        # The server checks renewal under its write lock. A GET can still see the previous lease during a commit.
        try:
            reply = self.request_on_isolate(isolate_id, 'renew', attempts=1)
            observation = self._isolate_observation(reply, isolate_id, None)
        except _IsolateStateConflictError:
            observation = self.inspect_isolate_loss(isolate_id, rejected_lease=_RejectedLease('renew', expiry))
            if observation.expiry is not None and observation.expiry.rejected_lease is not None:
                return replace(observation, expiry=None)  # This check was for the previous observed version.
            return observation
        except (ProtocolError, ServerUnavailableError) as error:
            return self._inspect_unconfirmed_renewal(isolate_id, expiry, error)
        # A successful write supersedes the earlier expiry, even if its receipt arrived late.
        return replace(observation, expiry=None, renewed=observation.expires_at is not None)

    def _inspect_unconfirmed_renewal(self, isolate_id: str, expiry: datetime, error: MutacompError) -> IsolateObservation:
        try:
            observation = self.inspect_isolate_loss(isolate_id)
        except (InvalidTokenError, PermissionDeniedError):
            raise
        except (APIError, ProtocolError):
            observation = None
        if observation is not None:
            if observation.has_failed or observation.loss is not None or observation.lease_live:
                return observation
            if observation.expires_at is not None and observation.expires_at > expiry:
                return replace(observation, expiry=None, renewed=True)
        raise _LeaseStateUnconfirmedError(
            'The API could not confirm whether the lease was renewed.',
            observed_ready=observation is not None and observation.status == 'ready',
        ) from error

    def _isolate_observation(self, reply: Reply, isolate_id: str, rejected_lease: Optional[_RejectedLease]) -> IsolateObservation:
        state = reply.mapping()
        if identifier(state.get('id')) != isolate_id:
            raise ProtocolError('The API returned a different isolate.')
        return isolate_observation(reply, state, rejected_lease=rejected_lease)

    def check(self) -> None:
        payload = self.request('GET', 'auth/check').mapping()
        scopes = {text(item) for item in array_value(payload.get('scopes'))}
        if payload.get('valid') is not True or not {'read', 'execute'} <= scopes:
            raise ProtocolError('The API did not confirm both read and execute permissions.')

    def download(self, path: str) -> bytes:
        reply = self.request('GET', path, raw=True)
        checksum = reply.headers.get('x-content-sha256')
        if checksum != hashlib.sha256(reply.content).hexdigest():
            raise ProtocolError('Artifact checksum verification failed.')
        return reply.content
