"""Remote command execution with independent lease and cancellation monitoring."""

import builtins
import os
import shlex
import sys
import threading
import time
from contextlib import suppress
from contextvars import ContextVar, Token
from copy import copy
from dataclasses import dataclass, field, replace
from datetime import datetime
from types import (
    FunctionType,
    GetSetDescriptorType,
    MemberDescriptorType,
    TracebackType,
)
from typing import (
    Callable,
    Dict,
    Generator,
    List,
    Literal,
    Mapping,
    NoReturn,
    Optional,
    Sequence,
    Set,
    Tuple,
    Type,
    TypeVar,
    Union,
    cast,
)
from uuid import uuid4
from weakref import finalize, ref

from cantok import AbstractToken, DefaultToken, SimpleToken
from semver import Version
from throng.abstracts.abstract_isolate import AbstractIsolate
from throng.abstracts.meta import (
    BenchmarkResult,
    Benchmarks,
    IsolateResourcesDescription,
)
from throng.abstracts.results import RunResultProtocol
from throng.errors import (
    CannotInstallDependencyError,
    InfrastructureError,
    InterruptedInstallationError,
    NotSuccessfulRunError,
)

from mutacomp.api import (
    API,
    IsolateObservation,
    ObservedExpiry,
    Reply,
    ServerClock,
    _IsolateStateConflictError,
)
from mutacomp.errors import (
    APIError,
    CancellationTimeoutError,
    InvalidTokenError,
    IsolateChainInterruptedError,
    IsolateClosedError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    IsolateUnavailableError,
    MetadataError,
    MutacompError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    _CommandUncertainty,
    _IsolateCleanup,
    _LeaseStateUnconfirmedError,
    _LossEvidence,
    _RejectedLease,
    _WorkIdentity,
)
from mutacomp.models import MutacompResult
from mutacomp.protocol import (
    command_isolate_failure,
    identifier,
    isolate_failure,
    number,
    object_value,
    optional_text,
    text,
    when,
)

TERMINAL = frozenset(('completed', 'cancelled', 'timed_out', 'isolate_failed', 'failed'))
PENDING = frozenset(('queued', 'dispatched', 'running', 'cancel_requested'))
DISPATCHED = frozenset(('dispatched', 'running'))
INFERRED_EXPIRY = frozenset((_LossEvidence.LEASE_DEADLINE, _LossEvidence.OBSERVED_LEASE_EXPIRY))
PROVISIONAL_EXPIRY = INFERRED_EXPIRY | {_LossEvidence.PENDING_EXPIRY_CANCELLATION}
_CancellationSource = Literal['token', 'deadline', 'abort']
# Ubuntu's runtime images mark their interpreter as externally managed (PEP 668); without the flag pip refuses every installation. For pip >= 23.1 the flag is a harmless no-op on images without the marker, and the executor is not root, so packages land in the user site.
_PIP_INSTALL = 'python3 -m pip install --break-system-packages -- '
_Error = TypeVar('_Error', bound=BaseException)
_LeaseError = TypeVar('_LeaseError', bound=MutacompError)
_CallbackValue = TypeVar('_CallbackValue')
_COMMAND_OUTCOME_UNAVAILABLE = 'The isolate was lost before the API confirmed the accepted command outcome.'
_EXCEPTION_FIELDS = cast(Mapping[str, object], vars(BaseException))
_EXCEPTION_DICT = cast(GetSetDescriptorType, _EXCEPTION_FIELDS['__dict__'])
_EXCEPTION_CAUSE = cast(GetSetDescriptorType, _EXCEPTION_FIELDS['__cause__'])
_EXCEPTION_CONTEXT = cast(GetSetDescriptorType, _EXCEPTION_FIELDS['__context__'])
_EXCEPTION_SUPPRESS_CONTEXT = cast(MemberDescriptorType, _EXCEPTION_FIELDS['__suppress_context__'])
_EXCEPTION_TRACEBACK = cast(GetSetDescriptorType, _EXCEPTION_FIELDS['__traceback__'])
_BUILTIN_ERRORS = tuple(
    value for value in cast(Mapping[str, object], vars(builtins)).values()
    if type(value) is type(BaseException) and issubclass(cast(Type[object], value), BaseException)
    and cast(Type[object], value).__module__ == 'builtins'
)


class _DeferredCommandError(Exception):
    """Preserve throng's failure message until a caller's constructor can run."""

    results: Tuple[RunResultProtocol, ...] = ()
    uncertainty: Optional[_CommandUncertainty] = None
    origin: Tuple[_WorkIdentity, ...] = ()
    scope_ref: Optional[Callable[[], Optional['_ScopeReports']]] = None
    worker: Optional[_CommandUncertainty] = None
    finish_worker: Optional[Callable[[], object]] = None


def _calls_user_error_constructor(exception: Union[BaseException, Type[BaseException]]) -> bool:
    return not isinstance(exception, BaseException) and all(exception is not builtin for builtin in _BUILTIN_ERRORS)


def _request_unavailable(error: APIError) -> bool:
    return error.status_code == 404 or isinstance(error, ServerUnavailableError)


def _with_results(error: MutacompError, results: Tuple[RunResultProtocol, ...]) -> MutacompError:
    failure = copy(error)
    failure.results = results
    return failure


def _copy_exception_links(target: BaseException, source: BaseException, *names: str) -> None:
    for name in names:
        descriptor = cast(Union[GetSetDescriptorType, MemberDescriptorType], _EXCEPTION_FIELDS[name])
        descriptor.__set__(target, cast(object, descriptor.__get__(source)))


def _copy_exception(error: _Error) -> Optional[_Error]:
    # The exception's constructor may need more than args.
    cls = type(error)
    hierarchy = cls.__mro__
    args_descriptor = cast(GetSetDescriptorType, _EXCEPTION_FIELDS['args'])
    args = cast(Tuple[object, ...], args_descriptor.__get__(error))
    for base in hierarchy:
        if base.__module__ == 'builtins' and issubclass(base, BaseException):
            with suppress(TypeError):
                clone = base.__new__(cls, *args)
                break
    else:
        return None
    args_descriptor.__set__(clone, args)
    fields = cast(Dict[str, object], _EXCEPTION_DICT.__get__(clone))
    fields.update(cast(Dict[str, object], _EXCEPTION_DICT.__get__(error)))
    for base in hierarchy[:hierarchy.index(BaseException)]:
        for name, member in cast(Mapping[str, object], vars(base)).items():
            if name != '__dict__' and isinstance(member, (MemberDescriptorType, GetSetDescriptorType)):
                with suppress(AttributeError):
                    member.__set__(clone, cast(object, member.__get__(error)))
    _copy_exception_links(clone, error, '__cause__', '__context__', '__suppress_context__', '__traceback__')
    return clone


def _failure_source(error: Optional[BaseException]) -> Optional[object]:
    return (error._lease_source or error) if isinstance(error, MutacompError) else error


def _failure_snapshot(error: _Error) -> _Error:
    if isinstance(error, MutacompError):
        if error._lease_source is None:
            # Keep provenance without holding the original error and its traceback.
            cast(Dict[str, object], error.__dict__).setdefault('_lease_source', object())
        snapshot = _copy_exception(error)
        if snapshot is not None:
            return cast(_Error, snapshot)
    return error


def _prefer_new_diagnosis(observed: Optional[MutacompError], previous: MutacompError) -> MutacompError:
    if observed is not None and _failure_source(observed) is not _failure_source(previous):
        return observed
    return previous


def _raise_replacement(error: BaseException, original: BaseException, cause: Optional[BaseException]) -> NoReturn:
    _copy_exception_links(error, original, '__traceback__')
    try:
        raise error from cause
    finally:
        _copy_exception_links(error, original, '__context__', '__suppress_context__')


def _merge_results(completed: Tuple[RunResultProtocol, ...], later: Tuple[RunResultProtocol, ...]) -> Tuple[RunResultProtocol, ...]:
    completed_ids = {id(step) for step in completed}
    return completed + tuple(step for step in later if id(step) not in completed_ids)


def _follows_work(error: MutacompError, cleanup: _IsolateCleanup) -> bool:
    return any(
        origin is not None and cleanup.work_identity in origin
        for origin in (error._preaccept_origin, error._work_origin)
    )


def _operation_mismatch(message: str) -> ProtocolError:
    error = ProtocolError(message)
    error._conflicting_operation = True
    return error


def _check_operation_target(payload: Dict[str, object], isolate_id: str, *, kind: Optional[str] = None) -> bool:
    if kind is not None and 'kind' in payload and payload['kind'] != kind:
        raise _operation_mismatch('The response belongs to a different kind of operation.')
    if 'isolate_id' not in payload:
        return False
    if identifier(payload['isolate_id']) != isolate_id:
        raise _operation_mismatch('The operation belongs to a different isolate.')
    return True


def _command_entry(reply: Reply, command_id: str, isolate_id: str) -> Dict[str, object]:
    rows = reply.array()
    if len(rows) != 1:
        raise ProtocolError('Expected exactly one command result.')
    row = object_value(rows[0])
    if identifier(row.get('id')) != command_id:
        raise _operation_mismatch('Result belongs to a different command.')
    _check_operation_target(row, isolate_id)
    return row


@dataclass(frozen=True)
class _CommandStatus:
    status: str
    cancel_reason: Optional[str]
    observed_at: float
    user_cancelled_at: Optional[float]
    cancellation_reported: Optional[bool]
    timeout_cancel_requested_at: Optional[datetime]
    dispatched: Optional[bool]

    @property
    def cancellation_uncertain(self) -> bool:
        # A timeout can replace the reason reported by an earlier cancellation receipt.
        return self.cancellation_reported is None or self.timeout_cancel_requested_at is not None


@dataclass(frozen=True)
class _FailedState:
    loss: IsolateLostError
    provisioning_failure: bool


def _timeout_cancellation(payload: Dict[str, object]) -> Tuple[Optional[bool], Optional[datetime]]:
    # The agent can report timed_out after a separate cancellation request.
    # The controller replaces the reason but keeps the original request timestamp.
    if 'cancel_requested_at' not in payload:
        return None, None
    requested_at, timeout = payload.get('cancel_requested_at'), payload.get('timeout_seconds')
    if requested_at is None:
        return False, None
    try:
        requested = when(requested_at)
        if 'started_at' not in payload or type(timeout) is not int or timeout <= 0:
            return None, requested
        started_at = payload['started_at']
        return started_at is None or (requested - when(started_at)).total_seconds() < timeout, requested
    except ProtocolError:
        return None, None


def _addressed_status(payload: Dict[str, object], reply: Reply, earlier_clock: Optional[ServerClock]) -> Optional[_CommandStatus]:
    if 'isolate_id' not in payload:
        return None
    status = optional_text(payload.get('status'))
    if status is None:
        return None
    observed_at = min(reply.event_observed_by(payload.get(field), earlier_clock) for field in ('finished_at', 'cancel_requested_at'))
    reason = optional_text(payload.get('cancel_reason'))
    terminal = status in TERMINAL
    recorded = status == 'cancel_requested' or terminal
    cancellation_reported, timeout_cancel_requested_at = (
        _timeout_cancellation(payload) if status == 'timed_out' and reason == 'timeout'
        else (recorded and (reason in ('user', 'isolate_deleted', 'isolate_expired') or (terminal and reason == 'timeout')), None)
    )
    dispatched = True if status in DISPATCHED or payload.get('dispatched_at') is not None or payload.get('started_at') is not None else (
        False if 'dispatched_at' in payload and 'started_at' in payload else None
    )
    return _CommandStatus(
        status, reason, observed_at,
        observed_at if recorded and reason == 'user' else None, cancellation_reported, timeout_cancel_requested_at, dispatched,
    )


@dataclass
class _Pending:
    identifier: str
    token: AbstractToken
    addressed: bool = False
    deadline: float = 0.0
    cancel_deadline: Optional[float] = None
    cancel_error: Optional[MutacompError] = None
    status_denial: Optional[APIError] = None
    cancel_source: Optional[_CancellationSource] = None
    token_cancel_attempt_at: Optional[float] = None
    cancellation: Optional[_CommandStatus] = None
    cancel_sent_at: Optional[float] = None
    user_cancellation_at: Optional[float] = None
    cancellation_reported: bool = False
    timeout_cancel_requested_at: Optional[datetime] = None
    terminal_status: Optional[_CommandStatus] = None
    result_observed_at: Optional[float] = None
    callback_uncertainty: _CommandUncertainty = field(default_factory=_CommandUncertainty)
    dispatched: bool = False
    cancel_found_terminal = False
    abort_requested: bool = False
    changed: threading.Event = field(default_factory=threading.Event)
    cancel_done: threading.Event = field(default_factory=threading.Event)

    def __post_init__(self) -> None:
        self.cancel_done.set()

    def cancelled_before(self, sent_at: Optional[float]) -> bool:
        return self.user_cancellation_at is not None and (sent_at is None or self.user_cancellation_at < sent_at)

    def token_cancellation_at(self) -> Optional[float]:
        sent_at = self.cancel_sent_at if self.cancel_source == 'token' else self.token_cancel_attempt_at
        if sent_at is not None and self.result_observed_at is not None and sent_at > self.result_observed_at:
            return None
        return None if self.cancelled_before(sent_at) else sent_at

    def observe_cancellation(self, receipt: _CommandStatus) -> None:
        if receipt.dispatched is True:
            self.dispatched = True
        self.cancellation_reported |= receipt.cancellation_reported is True
        self.timeout_cancel_requested_at = receipt.timeout_cancel_requested_at or self.timeout_cancel_requested_at
        observed_at = receipt.user_cancelled_at
        if observed_at is not None and (self.user_cancellation_at is None or observed_at < self.user_cancellation_at):
            self.user_cancellation_at = observed_at
        if receipt.status in TERMINAL:
            previous = self.terminal_status
            if previous is None:
                self.terminal_status = receipt
            elif previous.status == receipt.status:
                cancellation = receipt if previous.cancellation_reported is None and receipt.cancellation_reported is not None else previous
                dispatched = True if self.dispatched else (receipt.dispatched if previous.dispatched is None else previous.dispatched)
                self.terminal_status = replace(cancellation, dispatched=dispatched)

class _Lease:
    """Own no isolate reference, so the worker cannot keep a forgotten isolate alive."""

    expires_at: datetime

    def __init__(self, api: API, isolate_id: str, reply: Reply, payload: Dict[str, object]) -> None:
        self.api = api
        self.isolate_id = isolate_id
        self.stop = threading.Event()
        self.lock = threading.RLock()
        self._schedule_changed = threading.Condition(self.lock)
        self._loss_identity = object()
        self.cleanup = _IsolateCleanup()
        self.pending: Optional[_Pending] = None
        self._checking_token: Optional[_Pending] = None
        self._error: Optional[BaseException] = None
        self._worker_error: Optional[BaseException] = None
        self.ready = False
        self._ready_reply: Optional[Reply] = None
        self._failed_state: Optional[_FailedState] = None
        self._observed_lease: Optional[Tuple[datetime, float]] = None
        self._delete_started_at: Optional[float] = None
        self._delete_done = threading.Event()
        self._delete_lock = threading.Lock()
        self._delete_error: Optional[APIError] = None
        self._delete_observed = False
        self.destruction_accepted = False
        self.server_clock: Optional[ServerClock] = None
        self._lease_received_at: Optional[float] = None
        self._renewal_done = threading.Event()
        self._renewal_done.set()
        self._unconfirmed_renewal_at: Optional[float] = None
        self._schedule_renewal(reply, payload)
        self._pid = os.getpid()
        self.thread = threading.Thread(target=self._run, name='mutacomp-lease-' + isolate_id, daemon=True)

    def _owns_process(self) -> bool:
        return os.getpid() == self._pid

    def _schedule_renewal(self, reply: Reply, payload: Dict[str, object]) -> None:
        expiry = when(payload.get('expires_at'))
        ready = payload.get('status') == 'ready'
        if ready:
            self.mark_ready()
        with self.lock:
            received_clock = reply.server_clock()
            first_clock = self.server_clock is None and received_clock is not None
            accept_version = self._can_supersede_renewal(expiry, reply.sent_at)
            if not accept_version:
                if not first_clock:
                    return
                # Apply the first server clock to the lease we already hold.
                expiry = self.expires_at
            if received_clock is not None:
                previous = self.server_clock
                self.server_clock = received_clock if previous is None else received_clock.with_earlier_observation(previous)
            clock = received_clock or self.server_clock
            now = time.perf_counter()
            interval = float(self.api.settings.renew_interval)
            if clock is None:
                # Local wall time can guide renewal scheduling without proving lease expiry.
                estimate = (reply.deadline(expiry) - now) / 3
                deadline: Optional[float] = None
                delay = min(interval, estimate) if estimate > 0 else interval
            else:
                renew_by, deadline = clock.deadline_bounds(expiry)
                delay = min(interval, max(renew_by - now, 0) / 3)
            if accept_version:
                observed = self._observed_lease
                if observed is not None and (observed[0] == expiry or observed[1] <= reply.sent_at):
                    self._observed_lease = None
                self.expires_at = expiry
                previous_receipt = self._lease_received_at
                self._lease_received_at = reply.headers_at if previous_receipt is None else max(previous_receipt, reply.headers_at)
            self.deadline = deadline
            self.renew_at = now + delay
            self._schedule_changed.notify()
            if clock is not None and deadline is not None and deadline <= now:
                loss = IsolateLeaseExpiredError('The API returned an expired isolate lease.')
                loss._evidence = _LossEvidence.LEASE_DEADLINE if expiry > clock.date else _LossEvidence.OBSERVED_LEASE_EXPIRY
                loss._lease_expires_at = expiry
                raise loss
            if ready and accept_version:
                self._ready_reply = reply

    def start(self) -> None:
        self.thread.start()

    def mark_ready(self) -> None:
        with self.lock:
            self.ready = True
            if self._failed_state is not None:
                self._store_failure_locked(self._failed_state.loss)

    @property
    def ready_reply(self) -> Optional[Reply]:
        with self.lock:
            return self._ready_reply

    def check(self, *, refresh_loss: bool = False) -> None:
        with self.lock:
            error = self._error
            if error is None:
                pending = self.pending
                if pending is not None:
                    if pending.cancel_error is not None:
                        raise _failure_snapshot(pending.cancel_error)
                    if pending.cancel_deadline is not None and time.perf_counter() >= pending.cancel_deadline:
                        timeout = CancellationTimeoutError('Command cancellation was not confirmed by the API.')
                        timeout._from_operation = True
                        raise timeout
                return
        error = _failure_snapshot(error)
        if refresh_loss and isinstance(error, MutacompError):
            if isinstance(error, IsolateLeaseExpiredError):
                error = self.recheck_loss(error)
            else:
                self.refresh_failure(error)
        raise error

    def refresh_failure(self, error: MutacompError) -> None:
        with self.lock:
            came_from_worker = _failure_source(error) is _failure_source(self._worker_error)
        if isinstance(error, APIError) and error._isolate_state_conflict is not None:
            self.raise_failure(error, rejected_lease=error._isolate_state_conflict)
        if isinstance(error, (ServerUnavailableError, CancellationTimeoutError, _LeaseStateUnconfirmedError)) or (isinstance(error, ProtocolError) and came_from_worker):
            self.raise_failure(error)

    def lifecycle_diagnosis(self, error: BaseException) -> Optional[MutacompError]:
        if isinstance(error, (OperationTimeoutError, CancellationTimeoutError)) or (
            isinstance(error, APIError) and (_request_unavailable(error) or error._isolate_state_conflict is not None)
        ):
            return error
        with self.lock:
            if (isinstance(error, ProtocolError) and _failure_source(error) is _failure_source(self._worker_error)) or (
                isinstance(error, _LeaseStateUnconfirmedError) and _failure_source(error) is _failure_source(self._error)
            ):
                return error
        return None

    def reconcile_loss(self, request_error: Optional[MutacompError] = None, *, for_cleanup: bool = False) -> Optional[IsolateLostError]:
        with self.lock:
            worker_failure = self._worker_error
        loss = self.loss
        if loss is None:
            try:
                if isinstance(request_error, APIError) and request_error._isolate_state_conflict is not None:
                    self.refresh_failure(request_error)
                if isinstance(worker_failure, MutacompError):
                    self.refresh_failure(_failure_snapshot(worker_failure))
                if request_error is not None and self.lifecycle_diagnosis(request_error) is not None:
                    self.raise_failure(request_error)
            except MutacompError:
                pass  # Diagnosis without confirmed loss leaves the caller's error in place.
            loss = self.loss
        if isinstance(request_error, IsolateLostError) and _failure_source(loss) is _failure_source(request_error):
            loss = request_error
        if for_cleanup and loss is not None and loss._evidence in PROVISIONAL_EXPIRY:
            confirmed = self.recheck_loss(loss)
            return confirmed if isinstance(confirmed, IsolateLostError) and confirmed._evidence not in INFERRED_EXPIRY else None
        return loss

    def recheck_loss(self, original: IsolateLostError) -> MutacompError:
        recorded = self.failure
        failure = _prefer_new_diagnosis(recorded if isinstance(recorded, MutacompError) else None, original)
        if not isinstance(failure, IsolateLeaseExpiredError):
            return failure
        try:
            observation = self.api.inspect_isolate_loss(self.isolate_id)
            previous_expiry = failure._lease_expires_at
            if (
                failure._evidence == _LossEvidence.CONFIRMED_LEASE_EXPIRY
                and observation.expires_at is not None and observation.expires_at == previous_expiry
                and not observation.lease_live
            ):
                return _prefer_new_diagnosis(self.loss, failure)
            verify_with_renewal = failure._evidence in PROVISIONAL_EXPIRY or (
                observation.expiry is not None and observation.expiry.expires_at != previous_expiry
            )
            self.observe_state(observation, cause=failure, verify_with_renewal=verify_with_renewal)
        except IsolateUnavailableError as resolution:
            return self.loss or resolution
        except (InvalidTokenError, PermissionDeniedError) as denial:
            return self._resolve_expiry_denial(failure, denial)
        except (APIError, IsolateClosedError, ProtocolError):
            pass  # Verification can fail after observing a replacement lease.
        current = self.failure
        return _prefer_new_diagnosis(current if isinstance(current, MutacompError) else None, failure)

    def _resolve_expiry_denial(self, expiry: IsolateLeaseExpiredError, denial: APIError) -> MutacompError:
        with self.lock:
            current = self._error
            if isinstance(current, IsolateLeaseExpiredError) and current._evidence in INFERRED_EXPIRY:
                self._error = _failure_snapshot(denial)
                return denial
        return _prefer_new_diagnosis(_failure_snapshot(current) if isinstance(current, MutacompError) else None, expiry)

    def set_pending(self, pending: Optional[_Pending]) -> None:
        with self.lock:
            self.pending = pending
            self._schedule_changed.notify()

    def observe_command_status(self, pending: _Pending, receipt: _CommandStatus) -> Optional[IsolateLostError]:
        with self.lock:
            pending.observe_cancellation(receipt)
            if receipt.status == 'cancel_requested' and receipt.cancel_reason is not None:
                pending.cancellation = receipt
            if receipt.status in TERMINAL:
                if self.pending is pending:
                    self.pending = None
                pending.changed.set()
        loss = self.command_loss(receipt)
        if loss is not None:
            self.fail(loss)
        return loss

    def command_loss(self, receipt: _CommandStatus) -> Optional[IsolateLostError]:
        if receipt.status != 'isolate_failed' and self.deletion_could_have_cancelled(receipt):
            return None
        return command_isolate_failure(receipt.status, receipt.cancel_reason)

    def deletion_could_have_cancelled(self, receipt: _CommandStatus) -> bool:
        return receipt.cancel_reason == 'isolate_deleted' and self.could_have_deleted(receipt.observed_at)

    def command_status(self, command_id: str, *, cancel_sent_at: Optional[float] = None, report_denial: bool = False, for_retry_prefix: bool = False) -> Optional[_CommandStatus]:
        # The result's error field may come from the agent. The cancellation reason is set by the API.
        try:
            reply = self.api.request('POST', 'commands/statuses', payload={'ids': [command_id]}, attempts=1)
            status = _addressed_status(_command_entry(reply, command_id, self.isolate_id), reply, self.server_clock)
        except (APIError, ProtocolError) as error:
            detail = self.command_detail(command_id, report_denial=report_denial)
            if detail is None and report_denial and isinstance(error, (InvalidTokenError, PermissionDeniedError)):
                raise
            return detail
        if status is None:
            return self.command_detail(command_id, report_denial=report_denial)
        user_observed_at = status.user_cancelled_at
        user_cancellation_needs_time = user_observed_at is not None and cancel_sent_at is not None and user_observed_at >= cancel_sent_at
        timeout_needs_history = status.cancellation_reported is None
        if timeout_needs_history or user_cancellation_needs_time or (status.status != 'isolate_failed' and self.deletion_could_have_cancelled(status)):
            detail = self.command_detail(command_id, report_denial=timeout_needs_history and for_retry_prefix and report_denial)
            if detail is not None:
                user_at = detail.user_cancelled_at
                if user_observed_at is not None and (user_at is None or user_observed_at < user_at):
                    user_at = user_observed_at
                latest = status if timeout_needs_history and detail.status != status.status else detail
                reported = detail.cancellation_reported or status.cancellation_reported or latest.cancellation_reported
                return replace(latest, user_cancelled_at=user_at, cancellation_reported=reported)
        return status

    def command_detail(self, command_id: str, *, report_denial: bool = False) -> Optional[_CommandStatus]:
        try:
            reply = self.api.request('GET', 'commands/' + command_id, attempts=1)
            command = reply.mapping()
            if identifier(command.get('id')) == command_id and _check_operation_target(command, self.isolate_id):
                return _addressed_status(command, reply, self.server_clock)
        except (APIError, ProtocolError) as error:
            if report_denial and isinstance(error, (InvalidTokenError, PermissionDeniedError)):
                raise
        return None

    def timed_out_before_dispatch(self, pending: _Pending, *, look_up: bool = False) -> bool:
        receipt = pending.terminal_status
        if pending.dispatched or pending.cancellation_reported:
            return False
        if look_up and (receipt is None or receipt.dispatched is None or receipt.cancellation_reported is None):
            receipt = self.command_detail(pending.identifier)
        return (
            receipt is not None and receipt.status == 'timed_out' and receipt.dispatched is False
            and receipt.cancellation_reported is False and not (pending.dispatched or pending.cancellation_reported)
        )

    def finished_before_inferred_expiry(self, finished_at: object) -> bool:
        expiry = self.loss
        if not isinstance(expiry, IsolateLeaseExpiredError) or expiry._evidence not in INFERRED_EXPIRY or expiry._lease_expires_at is None:
            return False
        try:
            return when(finished_at) < expiry._lease_expires_at
        except ProtocolError:
            return False

    def cancel(self, pending: _Pending, source: _CancellationSource) -> None:
        started_at = time.perf_counter()

        def possible_send(sent_at: Optional[float]) -> None:
            with self.lock:
                pending.token_cancel_attempt_at = sent_at

        try:
            reply = self.api.request(
                'POST', 'commands/cancel', payload={'ids': [pending.identifier]},
                on_possible_send=possible_send if source == 'token' else None,
            )
        except (APIError, ProtocolError) as error:
            self._record_cancellation_send(pending, error._possibly_sent_at if isinstance(error, APIError) else started_at, source)
            raise
        self._record_cancellation_send(pending, reply.first_possible_send_at, source)
        try:
            status = _addressed_status(_command_entry(reply, pending.identifier, self.isolate_id), reply, self.server_clock)
        except ProtocolError:
            return  # An empty or malformed acknowledgement proves no terminal outcome.
        if status is not None:
            with self.lock:
                if status.status in TERMINAL and pending.cancel_sent_at == reply.sent_at:
                    pending.cancel_found_terminal = True
            self.observe_command_status(pending, status)

    def _record_cancellation_send(self, pending: _Pending, sent_at: Optional[float], source: _CancellationSource) -> None:
        with self.lock:
            if source == 'token':
                pending.token_cancel_attempt_at = None
            if sent_at is not None and (pending.cancel_sent_at is None or sent_at < pending.cancel_sent_at):
                pending.cancel_sent_at = sent_at
                pending.cancel_source = source

    def abort(self, pending: _Pending) -> None:
        with self.lock:
            if pending.abort_requested:
                return
            pending.abort_requested = True
            if not pending.cancel_done.is_set():
                return  # The worker handles the abort if its cancellation attempt fails.
        self._abort(pending)

    def _abort(self, pending: _Pending) -> None:
        with self.lock:
            if pending.terminal_status is not None:
                return
            errors = (self._worker_error, pending.cancel_error, self._delete_error)
        if any(isinstance(error, APIError) and error.status_code in (401, 403) for error in errors):
            return  # Renewal, deletion and cancellation require execute access.
        try:
            self.cancel(pending, 'abort')
        except Exception:  # noqa: BLE001 - best-effort cancellation preserves the original failure.
            pass

    def drain_cancellation(self, pending: _Pending, *, wait: bool = True) -> bool:
        with self.lock:
            if self.pending is pending:
                self.pending = None
            deadline = pending.cancel_deadline
        if wait and deadline is not None:
            pending.cancel_done.wait(max(0.0, deadline - time.perf_counter()))
        return pending.cancel_done.is_set()

    @property
    def failure(self) -> Optional[BaseException]:
        with self.lock:
            error = self._error
        return _failure_snapshot(error) if error is not None else None

    @property
    def loss(self) -> Optional[IsolateLostError]:
        error = self.failure
        return error if isinstance(error, IsolateLostError) else None

    def owns_error(self, error: MutacompError) -> bool:
        return error._lease_owner is self._loss_identity

    def mark_error(self, error: _LeaseError) -> _LeaseError:
        error._lease_owner = self._loss_identity
        return error

    def closed_error(self) -> IsolateClosedError:
        return self.mark_error(IsolateClosedError('The Mutating Compute isolate has been closed.'))

    def _store_failure_locked(self, error: BaseException) -> None:
        if isinstance(error, IsolateLostError) and error._lease_owner is None:
            self.mark_error(error)
        previous = self._error
        supersedes_expiry = isinstance(error, _LeaseStateUnconfirmedError) and isinstance(previous, IsolateLeaseExpiredError)
        if supersedes_expiry or not isinstance(previous, IsolateLostError) or (isinstance(error, IsolateLostError) and error._evidence > previous._evidence):
            self._error = _failure_snapshot(error)

    def fail(self, error: BaseException, *, observed_expiry: Optional[ObservedExpiry] = None, from_worker: bool = False, for_command: Optional[_Pending] = None) -> None:
        with self.lock:
            if for_command is not None and (self.pending is not for_command or self.stop.is_set()):
                return
            if observed_expiry is not None and self._observation_precedes_renewal(observed_expiry):
                return  # A successful renewal superseded the state seen by the diagnostic GET.
            if isinstance(error, IsolateLeaseExpiredError):
                if error._lease_expires_at is None:
                    error._lease_expires_at = observed_expiry.expires_at if observed_expiry is not None else self.expires_at
                if error._evidence in INFERRED_EXPIRY:
                    error = self._resolve_inferred_expiry_locked(error)
            self._store_failure_locked(error)
            if from_worker:
                self._worker_error = _failure_snapshot(error)
            self._stop_locked()

    def _resolve_inferred_expiry_locked(self, expiry: IsolateLeaseExpiredError) -> BaseException:
        previous = self._error
        if isinstance(previous, (InvalidTokenError, PermissionDeniedError, _LeaseStateUnconfirmedError)):
            return previous
        if isinstance(previous, IsolateLostError) and previous._evidence not in INFERRED_EXPIRY:
            return previous
        if self._failed_state is not None and self._failed_state.provisioning_failure:
            return IsolateUnavailableError('The remote isolate could not be provisioned.')
        observed = self._observed_lease
        if observed is not None and observed[0] != expiry._lease_expires_at:
            return _LeaseStateUnconfirmedError('The API reported a different lease expiry before the client stopped.')
        return expiry

    def request(
        self, action: str, *, payload: Optional[Dict[str, object]] = None, key: Optional[str] = None,
        on_possible_send: Optional[Callable[[Optional[float]], None]] = None,
    ) -> Reply:
        with self.lock:
            expiry = self.expires_at
        try:
            return self.api.request_on_isolate(
                self.isolate_id, action, payload=payload, key=key, on_possible_send=on_possible_send,
            )
        except _IsolateStateConflictError as error:
            failure = APIError(str(error), error.status_code, error.idempotency_key)
            failure._from_operation = True
            failure._attempt_count = error._attempt_count
            failure._earlier_attempt_uncertain = error._earlier_attempt_uncertain
            failure._possibly_sent_at = error._possibly_sent_at
            rejected = _RejectedLease(action, expiry if error.requires_live_lease else None, error._earlier_attempt_uncertain)
            failure._isolate_state_conflict = rejected
            if action != 'renew':
                self.mark_preaccept_failure(failure)
            self.raise_failure(failure, rejected_lease=rejected)
        except ServerUnavailableError as error:
            if action != 'renew' and error._possibly_sent_at is None:
                self.mark_preaccept_failure(error)
                self.raise_failure(error)
            raise

    def mark_preaccept_failure(self, failure: MutacompError) -> None:
        failure._preaccept_origin = self.cleanup.work_origin
        self.cleanup.request_error = failure

    def _observation_precedes_renewal(self, expiry: ObservedExpiry) -> bool:
        return expiry.expires_at != self.expires_at and not self._can_supersede_renewal(expiry.expires_at, expiry.request_sent_at)

    def _can_supersede_renewal(self, expiry: Optional[datetime], sent_at: float) -> bool:
        # A GET that overlaps a renewal can already see a later lease.
        return self._lease_received_at is None or sent_at >= self._lease_received_at or (expiry is not None and expiry > self.expires_at)

    def _verify_observed_expiry(self, observation: IsolateObservation, expiry: ObservedExpiry, *, verify_with_renewal: bool) -> IsolateObservation:
        # The server can renew before we get the receipt, or never deliver the receipt at all.
        if threading.current_thread() is not self.thread:
            self._renewal_done.wait()
        with self.lock:
            unconfirmed_at = self._unconfirmed_renewal_at
            if self._observation_precedes_renewal(expiry):
                return replace(observation, expiry=None)
            changed_version = self.expires_at != expiry.expires_at
        if expiry.rejected_lease is not None:
            if unconfirmed_at is not None or expiry.rejected_lease.earlier_attempt_uncertain or verify_with_renewal:
                return self.api.verify_expiry(self.isolate_id, expiry.expires_at)
            return replace(observation, expiry=None)
        if expiry.confirmed_by_rejection or (unconfirmed_at is None and not (changed_version or verify_with_renewal)):
            return observation
        if unconfirmed_at is not None and expiry.request_sent_at < unconfirmed_at:
            refreshed = self.api.inspect_isolate_loss(self.isolate_id)
            if refreshed.expiry is None:
                return refreshed
            self._remember_observation(refreshed)
            expiry = refreshed.expiry
        return self.api.verify_expiry(self.isolate_id, expiry.expires_at)

    def observe_state(self, observation: IsolateObservation, *, cause: Optional[MutacompError] = None, verify_with_renewal: bool = False) -> IsolateObservation:
        self._remember_observation(observation)
        if observation.expiry is not None:
            try:
                observation = self._verify_observed_expiry(observation, observation.expiry, verify_with_renewal=verify_with_renewal)
                self._remember_observation(observation)
            except _LeaseStateUnconfirmedError as error:
                if error.observed_ready:
                    self.mark_ready()
                if self.loss is not None:
                    self.fail(error)
                    self.check()
                raise
            except (APIError, ProtocolError) as error:
                if not isinstance(error, (InvalidTokenError, PermissionDeniedError)):
                    self._retain_lease_observation(observation)
                raise
        expiry, loss = observation.expiry, observation.loss
        if loss is not None and loss._evidence == _LossEvidence.UNATTRIBUTED_DESTRUCTION:
            observed_at = observation.reply.event_observed_by(observation.destroyed_at, self.server_clock)
            if self.could_have_deleted(observed_at):
                raise self._resolve_retired_expiry(observation) or self.loss or self.closed_error()
        if loss is None and observation.has_failed:
            # A ready response can reach the provisioning caller after this later failure.
            if threading.current_thread() is not self.thread:
                self._renewal_done.wait()
            state_failure = IsolateLostError('The API reports that the active isolate failed.')
            state_failure.__cause__ = cause
            with self.lock:
                known_provisioning_failure = (
                    observation.reported_failure or observation.reports_other_lease(self.expires_at)
                    or (self._failed_state is not None and self._failed_state.provisioning_failure)
                )
                self._failed_state = _FailedState(state_failure, known_provisioning_failure)
                if self.ready:
                    loss = state_failure
                    observation = replace(observation, loss=loss)
        if loss is not None:
            if loss.__cause__ is None and cause is not None:
                loss.__cause__ = cause
            self.fail(loss)
        if expiry is not None:
            expiry_loss = IsolateLeaseExpiredError('The API reports that the isolate lease expired.')
            if cause is not None:
                expiry_loss.__cause__ = cause
            if not expiry.confirmed_by_rejection:
                expiry_loss._evidence = _LossEvidence.OBSERVED_LEASE_EXPIRY
            self.fail(expiry_loss, observed_expiry=expiry)
        else:
            self._retain_lease_observation(observation, after_expiry=isinstance(cause, IsolateLeaseExpiredError))
            self._schedule_observed_renewal(observation)
        return observation

    def _schedule_observed_renewal(self, observation: IsolateObservation) -> None:
        expiry = observation.expires_at
        if expiry is None:
            return
        with self.lock:
            if self.stop.is_set():
                return
            # A first server date can advance the renewal within the clock's uncertainty.
            date = observation.reply.server_date()
            clock = self.server_clock
            first_clock = clock is None and date is not None
            renewed = expiry != self.expires_at and (
                observation.renewed or observation.lease_live
                or (date is None and clock is not None and clock.shows_live_lease(expiry, at=observation.reply.received_at))
            )
            if not (first_clock or renewed):
                return
            try:
                self._schedule_renewal(observation.reply, observation.reply.mapping())
            except IsolateLeaseExpiredError as loss:
                self.fail(loss)

    def _remember_observation(self, observation: IsolateObservation) -> None:
        if observation.status == 'ready':
            self.mark_ready()
        expiry = observation.expires_at
        if expiry is None:
            return
        with self.lock:
            if expiry != self.expires_at and self._can_supersede_renewal(expiry, observation.reply.sent_at):
                self._observed_lease = expiry, observation.reply.headers_at

    def _retain_lease_observation(self, observation: IsolateObservation, *, after_expiry: bool = False) -> None:
        with self.lock:
            current = self._error
            if not isinstance(current, IsolateLeaseExpiredError):
                return
            if observation.loss is not None:
                if current._evidence in INFERRED_EXPIRY:
                    self._error = _failure_snapshot(observation.loss)
                return
            if not after_expiry:
                if current._evidence not in INFERRED_EXPIRY or not self._can_supersede_renewal(observation.expires_at, observation.reply.sent_at):
                    return
            previous_expiry = current._lease_expires_at or self.expires_at
            if (
                observation.has_failed and current._evidence in INFERRED_EXPIRY
                and self._failed_state is not None and self._failed_state.provisioning_failure
            ):
                self._error = _failure_snapshot(IsolateUnavailableError('The remote isolate could not be provisioned.'))
            elif observation.renewed or (after_expiry and observation.lease_live) or (
                observation.expires_at is not None and observation.expires_at != previous_expiry
            ):
                self._error = _failure_snapshot(_LeaseStateUnconfirmedError('The API no longer confirms expiry of the lease that stopped the client.'))

    def raise_failure(self, error: MutacompError, *, rejected_lease: Optional[_RejectedLease] = None) -> NoReturn:
        recorded_loss = self.loss
        loss = recorded_loss
        if loss is None:
            try:
                observation = self.api.inspect_isolate_loss(self.isolate_id, rejected_lease=rejected_lease)
                self.observe_state(observation, cause=error)
            except (APIError, ProtocolError, _LeaseStateUnconfirmedError) as probe_error:
                loss = self.loss
                if loss is None:
                    raise error from probe_error
            loss = self.loss
        if loss is not None and _failure_source(loss) is not _failure_source(error):
            if (
                isinstance(loss, IsolateLeaseExpiredError) and rejected_lease is not None and rejected_lease.action != 'renew'
                and (recorded_loss is not None or loss._evidence in PROVISIONAL_EXPIRY)
            ):
                raise self.recheck_loss(loss) from error
            raise loss from error
        raise error

    def poll_provisioning(self) -> Reply:
        ready = self.ready_reply
        if ready is not None:
            return ready
        try:
            return self.api.request('GET', 'isolates/' + self.isolate_id)
        except APIError as error:
            if isinstance(error, ServerUnavailableError) and self.ready_reply is None:
                # An in-flight renewal can confirm readiness while the poll fails.
                self._renewal_done.wait()
            if _request_unavailable(error):
                loss = self.reconcile_loss()
                if loss is not None:
                    raise loss from error
            if isinstance(error, ServerUnavailableError):
                ready = self.ready_reply
                if ready is not None:
                    return ready
            raise

    def _stop_locked(self) -> None:
        self.stop.set()
        self._schedule_changed.notify()
        if self.pending is not None:
            self.pending.changed.set()

    def close(self) -> None:
        with self.lock:
            self._stop_locked()
            checking_token = self._checking_token
        # A user callback can be waiting for the operation that is cleaning up.
        if checking_token is None:
            self.thread.join()

    def delete(self, *, retry_transient: bool = False) -> None:
        if not self._owns_process():
            return
        with self._delete_lock:
            retry = retry_transient and isinstance(self._delete_error, ServerUnavailableError) and self.loss is None
            if retry or (self._delete_error is None and not self.destruction_accepted):
                try:
                    self._delete_done.clear()
                    self._delete_error = None
                    self._delete_once()
                except APIError as error:
                    self._delete_error = copy(error)  # Cache the diagnosis without retaining the caller's traceback.
                    raise
                finally:
                    self._delete_done.set()
            if self._delete_error is not None:
                raise copy(self._delete_error)

    def _delete_once(self) -> None:
        self.close()
        with self.lock:
            earlier_send = self._delete_started_at
            if earlier_send is None:
                self._delete_started_at = time.perf_counter()
        try:
            loss = self.loss
            reply, observation = self.api.delete_isolate(self.isolate_id, inspect=loss is None or isinstance(loss, IsolateLeaseExpiredError))
        except APIError as error:
            with self.lock:
                if earlier_send is None:
                    self._delete_started_at = error._possibly_sent_at
            raise
        sent_at = reply.first_possible_send_at if earlier_send is None else earlier_send
        with self.lock:
            self._delete_started_at = sent_at
            self.destruction_accepted = True
        if observation is not None:
            self._delete_observed = True
            self._observe_deletion(observation, sent_at)

    def _observe_deletion(self, observation: IsolateObservation, sent_at: float) -> None:
        with self.lock:
            was_ready = self.ready
        loss = observation.loss_before_delete(sent_at, self.server_clock, was_ready=was_ready)
        if loss is not None:
            self.fail(loss)
        else:
            self._resolve_retired_expiry(observation)

    def _resolve_retired_expiry(self, observation: IsolateObservation) -> Optional[IsolateUnavailableError]:
        with self.lock:
            expiry = self._error
            if isinstance(expiry, IsolateLeaseExpiredError) and expiry._evidence in INFERRED_EXPIRY:
                failure = observation.resolve_inferred_expiry(expiry._lease_expires_at, was_ready=self.ready)
                if failure is not None:
                    self._error = _failure_snapshot(failure)
                return failure
        return None

    def diagnose_after_delete(self, error: MutacompError) -> Optional[IsolateLostError]:
        try:
            self.delete()
        except APIError as cleanup_error:
            if not _request_unavailable(cleanup_error):
                return None  # Public cleanup reports a definitive DELETE error.
        if isinstance(error, IsolateLeaseExpiredError) and error._evidence == _LossEvidence.CONFIRMED_LEASE_EXPIRY and not self._delete_observed:
            self.recheck_loss(error)
        return self.reconcile_loss(error, for_cleanup=True)

    def finish_expiry_check(self, expiry: IsolateLeaseExpiredError) -> MutacompError:
        self.diagnose_after_delete(expiry)
        self.cleanup.expiry_checked = True
        denial = self._delete_error
        if isinstance(denial, (InvalidTokenError, PermissionDeniedError)):
            return self._resolve_expiry_denial(expiry, copy(denial))
        current = self.failure
        assert isinstance(current, MutacompError)  # This check starts with a recorded lease failure.
        return _prefer_new_diagnosis(current, expiry)

    def confirmed_cleanup_loss(self, failure: Optional[MutacompError] = None) -> Optional[IsolateLostError]:
        if failure is not None and not self.cleanup.expiry_checked:
            self.reconcile_loss(failure, for_cleanup=True)
        loss = self.loss
        return loss if loss is not None and loss._evidence not in INFERRED_EXPIRY else None

    def could_have_deleted(self, observed_at: float) -> bool:
        with self.lock:
            started_at = self._delete_started_at
        if started_at is None or started_at > observed_at:
            return False
        self._delete_done.wait()
        with self.lock:
            return self._delete_started_at is not None and self._delete_started_at <= observed_at

    def _wait(self) -> bool:
        with self._schedule_changed:
            if self.stop.is_set():
                return True
            now = time.perf_counter()
            deadlines = [self.renew_at, now + float(self.api.settings.poll_interval)]
            if self.deadline is not None:
                deadlines.append(self.deadline)
            if self.pending is not None:
                if self.pending.cancel_deadline is None:
                    deadlines.append(self.pending.deadline)
                elif not self.pending.changed.is_set():
                    deadlines.append(self.pending.cancel_deadline)
            self._schedule_changed.wait(max(0.0, min(deadlines) - now))
            return self.stop.is_set()

    def _renew(self) -> None:
        self._renewal_done.clear()
        try:
            reply = self.request('renew')
            payload = reply.mapping()
            if identifier(payload.get('id')) != self.isolate_id:
                raise ProtocolError('Renewal returned a different isolate.')
            self._schedule_renewal(reply, payload)
        except MutacompError as error:
            rejection = error._isolate_state_conflict if isinstance(error, APIError) else None
            if not isinstance(error, IsolateLostError) and (rejection is None or rejection.earlier_attempt_uncertain):
                with self.lock:
                    self._unconfirmed_renewal_at = time.perf_counter()
            raise
        finally:
            self._renewal_done.set()

    def _poll_token(self) -> Optional[Tuple[_Pending, bool]]:
        with self.lock:
            pending = self.pending
            if self.stop.is_set() or pending is None or pending.cancel_deadline is not None:
                return None
            if type(pending.token) is DefaultToken:
                return pending, False
            if type(pending.token) is SimpleToken:
                # A plain token cannot publish callback work or block lease cleanup.
                return pending, not pending.token
            self._checking_token = pending
            uncertainty = pending.callback_uncertainty
            previously_unconfirmed = uncertainty.callback_unconfirmed is True
            if not previously_unconfirmed:
                uncertainty.callback_unconfirmed = None
        commands = _CallbackCommands(background=True)
        try:
            with commands:
                return pending, not pending.token
        except BaseException as error:  # noqa: BLE001 - The callback belongs to one pending command.
            failure: BaseException = error
            if isinstance(error, InfrastructureError):
                failure = MutacompError('The cancellation token raised an infrastructure error.')
                failure.__cause__ = error
            self.fail(failure, from_worker=True, for_command=pending)
            return None
        finally:
            with self.lock:
                uncertainty.include_pending(commands.uncertainty)
                uncertainty.callback_unconfirmed = previously_unconfirmed or commands.completed_command or commands.uncertainty.unconfirmed
                self._checking_token = None

    def _run(self) -> None:
        try:
            while not self._wait():
                now = time.perf_counter()
                with self.lock:
                    if self.stop.is_set():
                        return
                    pending = self.pending
                    if pending is not None and pending.cancel_deadline is not None and now >= pending.cancel_deadline:
                        pending.changed.set()
                    if self.deadline is not None and now >= self.deadline:
                        loss = IsolateLeaseExpiredError('The isolate lease expired without renewal.')
                        loss._evidence = _LossEvidence.LEASE_DEADLINE
                        self.fail(loss, from_worker=True)
                        return
                    renew_now = now >= self.renew_at
                if renew_now:
                    self._renew()
                checked_token = self._poll_token()
                if checked_token is None:
                    continue
                pending, cancelled_by_token = checked_token
                if not cancelled_by_token and time.perf_counter() < pending.deadline:
                    continue
                with self.lock:
                    if self.stop.is_set() or self.pending is not pending:
                        continue
                    pending.cancel_deadline = time.perf_counter() + self.api.settings.cancellation_timeout
                    pending.cancel_done.clear()
                try:
                    self.cancel(pending, 'token' if cancelled_by_token else 'deadline')
                except MutacompError as error:
                    with self.lock:
                        pending.cancel_error = error
                        pending.changed.set()
                finally:
                    with self.lock:
                        abort = pending.abort_requested and pending.cancel_error is not None
                        pending.cancel_done.set()
                    if abort:
                        self._abort(pending)
        except BaseException as error:  # noqa: BLE001 - wake callers on any worker termination.
            self.fail(error, from_worker=True)


@dataclass
class _ScopeFailure:
    results: Tuple[RunResultProtocol, ...]
    uncertainty: _CommandUncertainty
    origin: Tuple[_WorkIdentity, ...]
    interruption: bool = False

    def merge(self, nested: '_ScopeFailure') -> '_ScopeFailure':
        if not self.origin or self.origin[0] not in nested.origin:
            return self
        uncertainty = replace(self.uncertainty)
        uncertainty.include(nested.uncertainty)
        return replace(
            self, results=_merge_results(self.results, nested.results), uncertainty=uncertainty,
            interruption=self.interruption or nested.interruption,
        )


_ErrorRef = Callable[[], Optional[BaseException]]


@dataclass
class _FramedFailure:
    scope: object
    owner: Union[BaseException, _ErrorRef]
    report: _ScopeFailure

    def matches(self, error: BaseException) -> bool:
        return self.owner is error if isinstance(self.owner, BaseException) else self.owner() is error


def _propagate_scope_failure(error: BaseException) -> NoReturn:
    raise error


def _raise_scope_failure(error: BaseException, failure: _FramedFailure, cause: Optional[BaseException] = None) -> NoReturn:
    # This private traceback frame owns the report through its globals, which survive clear_frames().
    namespace: Dict[str, object] = {'__name__': __name__, '_scope_failure': failure}
    propagate = cast(Callable[[BaseException], NoReturn], FunctionType(_propagate_scope_failure.__code__, namespace))
    if cause is not None:
        _EXCEPTION_CAUSE.__set__(error, cause)
    propagate(error)


class _ScopeReports:
    def __init__(self) -> None:
        self.thread = threading.current_thread()
        self.identity = object()
        self._lock = threading.RLock()
        self._reports: Dict[int, Tuple[_ErrorRef, _ScopeFailure]] = {}
        self._uncertainty = _CommandUncertainty()
        self._callbacks: Set[Tuple['_CallbackCommands', Optional[_CommandUncertainty]]] = set()
        self._workers: Set[_CommandUncertainty] = set()

    def _has_callback(self) -> bool:
        return any(worker is None or worker in self._uncertainty.callbacks for _, worker in self._callbacks.copy())

    def callback_active(self) -> bool:
        with self._lock:
            return self._has_callback()

    def start_worker(self, worker: _CommandUncertainty, during_callback: bool) -> None:
        with self._lock:
            self._workers.add(worker)
            if during_callback or self._has_callback():
                self.watch(_CommandUncertainty(callbacks=frozenset((worker,))))

    def finish_worker(self, worker: _CommandUncertainty) -> None:
        worker.callback_unconfirmed = False
        self._workers.discard(worker)

    def defer_worker(self, error: _DeferredCommandError, worker: _CommandUncertainty) -> None:
        owner = ref(self)

        def finish() -> None:
            worker.callback_unconfirmed = False
            scope = owner()
            if scope is not None:
                scope._workers.discard(worker)

        error.worker = worker
        error.finish_worker = finalize(error, finish)

    def invoke_callback(
        self, callback: Callable[[], _CallbackValue], *, commands: '_CallbackCommands', worker: Optional[_CommandUncertainty] = None,
    ) -> _CallbackValue:
        if worker is None and threading.current_thread() is not self.thread:
            return callback()
        active = commands, worker
        try:
            with self._lock:
                self._callbacks.add(active)
                if self._has_callback():
                    self.watch(_CommandUncertainty(callbacks=frozenset(self._workers)))
            return callback()
        finally:
            self._callbacks.discard(active)

    def background_callbacks(self, origins: Set['_CallbackCommands']) -> Tuple['_CallbackCommands', ...]:
        if threading.current_thread() is self.thread:
            return ()
        with self._lock:
            active = self._callbacks.copy()
            if any(commands in origins for commands, _ in active):
                return ()
            return tuple(commands for commands, worker in active if worker is not None)

    def watch(self, uncertainty: _CommandUncertainty) -> None:
        with self._lock:
            self._uncertainty.include_pending(uncertainty)

    def blocks_retry(self) -> bool:
        with self._lock:
            return self._uncertainty.has_unconfirmed()

    def record(self, error: BaseException, report: _ScopeFailure) -> _FramedFailure:
        owner = ref(self)
        identifier = id(error)

        def forget(key: _ErrorRef) -> None:
            scope = owner()
            if scope is not None:
                with scope._lock:
                    entry = scope._reports.get(identifier)
                    if entry is not None and entry[0] is key:
                        del scope._reports[identifier]

        with self._lock:
            try:
                key = ref(error, forget)
            except TypeError:
                return _FramedFailure(self.identity, error, report)
            previous = self._reports.get(identifier)
            if previous is not None and previous[0]() is error:
                report = report.merge(previous[1])
            self._reports[identifier] = key, report
        return _FramedFailure(self.identity, key, report)

    def find(self, error: BaseException) -> Optional[_ScopeFailure]:
        with self._lock:
            entry = self._reports.get(id(error))
            return entry[1] if entry is not None and entry[0]() is error else None


class _CallbackWork(threading.local):
    cleanup: Optional[_IsolateCleanup] = None
    latest_cleanup: Optional[_IsolateCleanup] = None
    closing_failure: Optional[Tuple[BaseException, _ScopeFailure]] = None
    worker: Optional[_CommandUncertainty] = None
    depth = 0

    def related_cleanup(self, current: _IsolateCleanup) -> _IsolateCleanup:
        callback = self.cleanup
        if callback is not None and not current.follows(callback):
            return self.latest_cleanup or callback
        return current


_CommandOrigins = Tuple[Callable[[], Optional['_CallbackCommands']], ...]


class _CallbackOutcome:
    def __init__(self) -> None:
        self.unconfirmed = _CommandUncertainty(callback_unconfirmed=None)
        self.replay_risk = _CommandUncertainty(callback_unconfirmed=None)

    def watch_callback(self, uncertainty: _CommandUncertainty) -> None:
        self.unconfirmed.watch_callback(uncertainty)
        self.replay_risk.watch_callback(uncertainty)

    def finish(self, unconfirmed: bool, *, ran: bool = False) -> None:
        self.replay_risk.callback_unconfirmed = unconfirmed or ran
        self.unconfirmed.callback_unconfirmed = unconfirmed


class _CallbackCommands:
    _local = threading.local()
    _origins: ContextVar[_CommandOrigins] = ContextVar('mutacomp_background_command_origins', default=())

    def __init__(self, uncertainty: Optional[_CommandUncertainty] = None, *, background: bool = False) -> None:
        self.uncertainty = _CommandUncertainty() if uncertainty is None else uncertainty
        self.completed_command = False
        self._parent: Optional['_CallbackCommands'] = None
        self._background = background
        self._effects = _CommandUncertainty()
        self._effect_lock = threading.Lock()
        self._origin: Optional[Token[_CommandOrigins]] = None

    @property
    def unconfirmed(self) -> bool:
        return self.uncertainty.has_unconfirmed()

    @classmethod
    def current(cls) -> Optional['_CallbackCommands']:
        return cast(Optional['_CallbackCommands'], getattr(cls._local, 'scope', None))

    @classmethod
    def watch_nested_command(cls, scope: Optional[_ScopeReports]) -> Optional[_CallbackOutcome]:
        callbacks = {commands for origin in cls._origins.get() if (commands := origin()) is not None}
        if scope is not None:
            callbacks.update(scope.background_callbacks(callbacks))
        if not callbacks:
            return None
        outcome = _CallbackOutcome()
        watching = False
        for commands in callbacks:
            watching |= commands.watch_effect(outcome)
        return outcome if watching else None

    def watch_effect(self, outcome: _CallbackOutcome) -> bool:
        with self._effect_lock:
            if self._origin is None:
                return False
            effect = outcome.replay_risk if self._background else outcome.unconfirmed
            self._effects.include_pending(_CommandUncertainty(callbacks=frozenset((effect,))))
            return True

    def __enter__(self) -> '_CallbackCommands':
        self._parent = self.current()
        self.uncertainty.callbacks |= {self._effects}
        previous = self._origins.get()
        try:
            self._origin = self._origins.set((*previous, ref(self)))
            self._local.scope = self
            return self
        except BaseException:
            self._local.scope = self._parent
            if self._origin is None:
                self._origins.set(previous)
            else:
                origin, self._origin = self._origin, None
                self._origins.reset(origin)
            raise

    def __exit__(
        self, _type: Optional[Type[BaseException]], _error: Optional[BaseException], _traceback: Optional[TracebackType],
    ) -> None:
        origin = self._origin
        assert origin is not None
        try:
            with self._effect_lock:
                self._origin = None
        finally:
            self._origin = None
            self._local.scope = self._parent
            self._origins.reset(origin)
        self.uncertainty.compact()
        if self._parent is not None:
            self._parent.uncertainty.include(self.uncertainty)
            self._parent.completed_command |= self.completed_command


class _WorkScope:
    def __init__(self, lifetime: Generator[bool, Optional[BaseException], Optional[_FramedFailure]]) -> None:
        self._lifetime = lifetime

    def __enter__(self) -> bool:
        return next(self._lifetime)

    def __exit__(
        self, _type: Optional[Type[BaseException]], error: Optional[BaseException], _traceback: Optional[TracebackType],
    ) -> None:
        # Send the exception as data so the generator need not alter its traceback.
        report = None
        try:
            self._lifetime.send(error)
        except StopIteration as done:
            report = cast(Optional[_FramedFailure], done.value)
        if report is not None:
            assert error is not None
            _raise_scope_failure(error, report)


def _traceback_report(error: BaseException, traceback: Optional[TracebackType], scope: _ScopeReports) -> Optional[_ScopeFailure]:
    report: Optional[_ScopeFailure] = None
    while traceback is not None:
        frame = traceback.tb_frame
        traceback = traceback.tb_next
        if frame.f_code is not _propagate_scope_failure.__code__:
            continue
        candidate = cast(Mapping[str, object], frame.f_globals).get('_scope_failure')
        if isinstance(candidate, _FramedFailure) and candidate.scope is scope.identity and candidate.matches(error):
            scope.watch(candidate.report.uncertainty)
            report = candidate.report if report is None else report.merge(candidate.report)
    return report


def _find_scope_failure(error: Optional[BaseException], traceback: Optional[TracebackType], scope: Optional[_ScopeReports]) -> Optional[Tuple[BaseException, _ScopeFailure]]:
    if error is None or scope is None:
        return None
    selected: Optional[Tuple[BaseException, _ScopeFailure]] = None
    pending = [(error, traceback, True)]
    seen: Set[Tuple[int, bool]] = set()
    while pending:
        current, trace, visible = pending.pop()
        identity = id(current), visible
        if identity in seen:
            continue
        seen.add(identity)
        report = _traceback_report(current, trace, scope)
        if report is None:
            report = scope.find(current)
            if report is not None:
                scope.watch(report.uncertainty)
        if report is not None and visible and selected is None:
            selected = current, report
        if sys.version_info >= (3, 11) and isinstance(current, BaseExceptionGroup):  # pragma: no cover (<py311)
            group_fields = cast(Mapping[str, object], vars(BaseExceptionGroup))
            group_exceptions = cast(MemberDescriptorType, group_fields['exceptions'])
            members = cast(Tuple[BaseException, ...], group_exceptions.__get__(current))
            for member in reversed(members):
                pending.append((member, cast(Optional[TracebackType], _EXCEPTION_TRACEBACK.__get__(member)), visible))
        cause = cast(Optional[BaseException], _EXCEPTION_CAUSE.__get__(current))
        context = cast(Optional[BaseException], _EXCEPTION_CONTEXT.__get__(current))
        if context is not None and context is not cause:
            show_context = visible and cause is None and not cast(bool, _EXCEPTION_SUPPRESS_CONTEXT.__get__(current))
            pending.append((context, cast(Optional[TracebackType], _EXCEPTION_TRACEBACK.__get__(context)), show_context))
        if cause is not None:
            pending.append((cause, cast(Optional[TracebackType], _EXCEPTION_TRACEBACK.__get__(cause)), visible))
    return selected


class MutacompIsolate(AbstractIsolate):
    def __init__(self, api: API, isolate_id: str, computer_id: str, lease: _Lease) -> None:
        self._closed = True
        self._scope_reports: Optional[_ScopeReports] = None
        self._state_lock = threading.Lock()
        self._operations = threading.RLock()
        self._callback_work = _CallbackWork()
        self._work_generation = 0
        self._kill_lock = threading.Lock()
        self._api = api
        self._id = isolate_id
        self._computer_id = computer_id
        self._lease = lease
        self._pid = os.getpid()
        self._setting_up = True
        self._setup_results: List[RunResultProtocol] = []
        self._closed = False

    def _owns_process(self) -> bool:
        return os.getpid() == self._pid and self._lease._owns_process()

    def _finish_setup(self) -> None:
        with self._work():
            try:
                self._check_before_work()
            except MutacompError as error:
                self._check_chain_interruption(self._setup_results, error)
                raise
            self._setting_up = False

    def __del__(self) -> None:
        try:
            self.kill()
        except Exception:  # noqa: BLE001
            pass

    def _closed_error(self) -> Optional[IsolateClosedError]:
        with self._state_lock:
            if self._closed:
                return self._lease.closed_error()
            return None

    def _check_alive(self, *, refresh_loss: bool = True) -> None:
        closed = self._closed_error()
        if closed is not None:
            raise closed
        self._lease.check(refresh_loss=refresh_loss)

    def _check_before_work(self, *, read_only: bool = False) -> None:
        try:
            self._begin_work(continuing=self._callback_work.depth > 0, read_only=read_only)
            if self._lease.destruction_accepted and self._closed_error() is None and self._lease.loss is None:
                self._lease.fail(IsolateLostError('The previous operation retired this isolate.'))
            self._check_alive()
        except MutacompError as error:
            error._work_origin = self._lease.cleanup.work_origin
            if self._lease.lifecycle_diagnosis(error) is not None:
                self._lease.mark_preaccept_failure(error)
            raise

    def _begin_work(self, *, continuing: bool = False, allow_closed: bool = False, read_only: bool = False) -> bool:
        with self._state_lock:
            if self._closed:
                if allow_closed:
                    return False
                raise self._lease.closed_error()
            current = self._lease.cleanup
            completed = current.results if continuing else tuple(self._setup_results)
            parent = self._callback_work.cleanup
            if continuing:
                parent = current if read_only else current.previous_cleanup
            else:
                self._work_generation += 1
            self._lease.cleanup = _IsolateCleanup(
                results=completed,
                uncertainty=replace(current.uncertainty) if continuing else _CommandUncertainty(),
                previous_cleanup=parent,
                work_identity=current.work_identity if continuing else _WorkIdentity(self._work_generation),
            )
            return True

    def _work(self, *, read_only: bool = False, allow_closed: bool = False, defer_constructor: bool = False) -> _WorkScope:
        return _WorkScope(self._work_lifetime(read_only=read_only, allow_closed=allow_closed, defer_constructor=defer_constructor))

    def _work_lifetime(self, *, read_only: bool, allow_closed: bool, defer_constructor: bool) -> Generator[bool, Optional[BaseException], Optional[_FramedFailure]]:
        if not self._owns_process():
            self._closed = True
            with suppress(Exception):
                self._api.close()
            raise IsolateClosedError('The isolate belongs to another process.')
        work = self._callback_work
        depth = work.depth
        scope = self._scope_reports
        previous_worker = work.worker
        worker = _CommandUncertainty(callback_unconfirmed=None) if scope is not None and threading.current_thread() is not scope.thread else None
        during_callback = scope.callback_active() if scope is not None and worker is not None else False
        handoff = False
        report: Optional[_FramedFailure] = None
        try:
            if depth == 0:
                self._operations.acquire()
            previous_cleanup = self._lease.cleanup
            if depth == 0 and not self._begin_work(allow_closed=allow_closed):
                yield False
            else:
                if scope is not None and worker is not None:
                    scope.start_worker(worker, during_callback)
                work.worker = worker
                work.depth = depth + 1
                try:
                    error = yield True
                    if isinstance(error, _DeferredCommandError):
                        cleanup = self._lease.cleanup
                        error.results = cleanup.results
                        error.uncertainty = cleanup.copy_uncertainty()
                        error.origin = cleanup.work_origin
                        error.scope_ref = ref(scope) if scope is not None else None
                        if defer_constructor and scope is not None and worker is not None:
                            scope.defer_worker(error, worker)
                            handoff = True
                    elif error is not None and work.depth:
                        report = self._record_work_failure(error, read_only=read_only)
                finally:
                    if work.depth:
                        self._finish_work_cleanup(previous_cleanup, read_only=read_only, outermost=depth == 0, scope=scope, worker=worker)
        finally:
            work.depth = depth
            work.worker = previous_worker
            if scope is not None and worker is not None and not handoff:
                scope.finish_worker(worker)
            if depth == 0:
                with suppress(RuntimeError):  # An interrupted lock transfer may have left it unowned.
                    self._operations.release()
        return report

    def _finish_work_cleanup(
        self, previous: _IsolateCleanup, *, read_only: bool, outermost: bool,
        scope: Optional[_ScopeReports], worker: Optional[_CommandUncertainty],
    ) -> None:
        cleanup = self._lease.cleanup
        callback = _CallbackCommands.current()
        if callback is not None:
            callback.uncertainty.include(cleanup.copy_uncertainty())
        if worker is not None:
            worker.include(cleanup.copy_uncertainty())
        elif scope is not None:
            scope.watch(cleanup.copy_uncertainty())
        work = self._callback_work
        if read_only:
            if cleanup.request_error is None and not cleanup.expiry_checked and cleanup.interruption is None:
                self._lease.cleanup = previous
                return
            related = work.related_cleanup(previous)
            cleanup.previous_results = related.results or related.previous_results
        if outermost and work.cleanup is not None:
            work.latest_cleanup = cleanup
            if not read_only:
                work.cleanup.results = _merge_results(work.cleanup.results, cleanup.results)
                work.cleanup.uncertainty.include(cleanup.uncertainty)

    def _record_work_failure(self, error: BaseException, *, read_only: bool) -> Optional[_FramedFailure]:
        work = self._callback_work
        failure = error
        interruption = False
        if work.depth == 1 and isinstance(error, MutacompError):
            failure = self._finish_work_failure(error, read_only=read_only)
            if failure is not error:
                failure._work_origin = self._lease.cleanup.work_origin
            if _follows_work(failure, self._lease.cleanup):
                if failure._work_failed_generation is None:
                    failure._work_failed_generation = self._work_generation
                if failure.results:
                    self._lease.cleanup.interruption = failure
                    interruption = True
        cleanup = self._lease.cleanup
        _scope_failure = self._report_scope_failure(failure, cleanup.results, cleanup.copy_uncertainty(), cleanup.work_origin, interruption=interruption)
        if failure is not error:
            cause = failure.__cause__ or error
            if _scope_failure is not None:
                _raise_scope_failure(failure, _scope_failure, cause)
            raise failure from cause
        return _scope_failure

    def _report_scope_failure(self, error: BaseException, results: Tuple[RunResultProtocol, ...], uncertainty: _CommandUncertainty, origin: Tuple[_WorkIdentity, ...], *, interruption: bool = False) -> Optional[_FramedFailure]:
        scope = self._scope_reports
        if scope is not None:
            return scope.record(error, _ScopeFailure(results, uncertainty, origin, interruption))
        return None

    def _defer_scope_retry(self) -> bool:
        scope = self._scope_reports
        if scope is None:
            # During package or preparation setup the isolate has not been exposed to callbacks yet.
            return self._setting_up
        return scope.thread is threading.current_thread()

    def _invoke_scope_callback(self, callback: Callable[[], _CallbackValue], commands: _CallbackCommands) -> _CallbackValue:
        scope = self._scope_reports
        return scope.invoke_callback(callback, commands=commands, worker=self._callback_work.worker) if scope is not None else callback()

    def _finish_work_failure(self, error: MutacompError, *, read_only: bool) -> MutacompError:
        cleanup = self._lease.cleanup
        if isinstance(error, IsolateLeaseExpiredError) and self._lease.owns_error(error):
            completed = _merge_results(cleanup.results, error.results)
            resolution: MutacompError = error
            verified: Dict[str, _CommandStatus] = {}
            try:
                blocks_retry = self._review_retry_prefix(completed, error, verified)
                if not blocks_retry and not cleanup.expiry_checked and (completed or error._evidence in PROVISIONAL_EXPIRY):
                    resolution = self._lease.finish_expiry_check(error)
                    blocks_retry = isinstance(resolution, IsolateLostError) and not isinstance(resolution, IsolateLeaseExpiredError)
                    if isinstance(resolution, IsolateLeaseExpiredError):
                        blocks_retry = self._review_retry_prefix(completed, resolution, verified)
            except (InvalidTokenError, PermissionDeniedError) as denial:
                self._lease._resolve_expiry_denial(error, denial)
                resolution, blocks_retry = denial, False
            if completed and blocks_retry:
                interrupted = self._lease.mark_error(IsolateChainInterruptedError(completed))
                interrupted.__cause__ = resolution
                return interrupted
            return _with_results(resolution, completed) if completed else resolution
        if not read_only and cleanup.can_retry(error):
            return self._lease.diagnose_after_delete(error) or error
        return error

    def get_id(self) -> str:
        return 'mutacomp:' + self._api.base_url + ':' + self._id

    def get_resources_description(self) -> IsolateResourcesDescription:
        # The API does not expose the neighbors sharing this computer, and the runtime has network access.
        return IsolateResourcesDescription(shared=True, shared_with=None, internet=True)

    def kill(self) -> None:
        if not self._owns_process():
            self._closed = True
            with suppress(Exception):
                self._api.close()
            return
        with self._kill_lock:
            with self._state_lock:
                if self._closed:
                    return
                self._closed = True
            try:
                self._lease.delete(retry_transient=True)
            except APIError as error:
                # A drained operation or a final state lookup can establish loss while HTTP is still open.
                with self._operations:
                    cleanup = self._lease.cleanup
                    if not _request_unavailable(error) or self._lease.confirmed_cleanup_loss(cleanup.request_error or error) is None:
                        self._lease.mark_error(error)
                        closing_failure = self._callback_work.closing_failure
                        if closing_failure is not None:
                            source, report = closing_failure
                            error.results = report.results
                            cause = source.__cause__
                            if report.interruption:
                                error.results = _merge_results(error.results, cast(MutacompError, source).results)
                                raise error from source
                            if isinstance(cause, IsolateChainInterruptedError) and self._lease.owns_error(cause):
                                error.results = _merge_results(error.results, cause.results)
                                raise error from cause
                            raise
                        cleanup = self._callback_work.related_cleanup(cleanup)
                        interruption = cleanup.interruption
                        results = interruption.results if interruption is not None else cleanup.results or cleanup.previous_results or tuple(self._setup_results)
                        callback = self._callback_work.cleanup
                        error.results = _merge_results(callback.results, results) if callback is not None else results
                        if interruption is not None:
                            raise error from interruption
                        raise
            else:
                with self._operations:
                    request_error = self._lease.cleanup.request_error
                    if request_error is not None and self._lease.loss is None:
                        self._lease.confirmed_cleanup_loss(request_error)
            finally:
                with self._operations:
                    self._lease.cleanup.loss = self._lease.confirmed_cleanup_loss()
                    self._api.close()

    def run(self, command: str, token: AbstractToken = DefaultToken(), exception: Union[bool, BaseException, Type[BaseException]] = False) -> RunResultProtocol:  # noqa: B008
        if exception is not True:
            if exception is False or exception is _DeferredCommandError:
                return super().run(command, token=token, exception=exception)
            try:
                with self._work(defer_constructor=_calls_user_error_constructor(exception)):
                    return super().run(command, token=token, exception=_DeferredCommandError)
            except _DeferredCommandError as error:
                deferred = error
            self._raise_command_policy(exception, deferred)
        with self._work():
            completed = len(self._lease.cleanup.results)
            try:
                return super().run(command, token=token, exception=True)
            except NotSuccessfulRunError as error:
                if len(self._lease.cleanup.results) > completed:
                    self._raise_failed_step(error)
                raise

    def chain(self, *commands: str, token: AbstractToken = DefaultToken(), exception: Union[bool, BaseException, Type[BaseException]] = False) -> List[RunResultProtocol]:  # noqa: B008
        if isinstance(exception, bool):
            return self._chain(commands, token, exception)
        try:
            return self._chain(commands, token, _DeferredCommandError, defer_constructor=_calls_user_error_constructor(exception))
        except _DeferredCommandError as error:
            deferred = error
        self._raise_command_policy(exception, deferred)

    def _raise_command_policy(self, exception: Union[BaseException, Type[BaseException]], deferred: _DeferredCommandError) -> NoReturn:
        scope = deferred.scope_ref() if deferred.scope_ref is not None else self._scope_reports
        commands = _CallbackCommands(deferred.uncertainty, background=deferred.worker is not None)
        try:
            with commands:
                if isinstance(exception, BaseException):
                    raise exception
                constructor = exception

                def instantiate() -> BaseException:
                    return constructor(str(deferred))

                if scope is None or not _calls_user_error_constructor(constructor):
                    raise instantiate()
                raise scope.invoke_callback(instantiate, commands=commands, worker=deferred.worker)
        except BaseException as error:
            failure = error
            if isinstance(error, InfrastructureError) and commands.uncertainty.has_unconfirmed(include_active=not self._defer_scope_retry()):
                failure = self._unconfirmed_command_error(error, deferred.results)
            if deferred.worker is not None:
                commands.uncertainty.unconfirmed |= commands.completed_command
            _scope_failure = self._report_scope_failure(failure, deferred.results, commands.uncertainty, deferred.origin)
            if _scope_failure is not None:
                _raise_scope_failure(failure, _scope_failure, error if failure is not error else None)
            if failure is not error:
                raise failure from error
            raise
        finally:
            worker = deferred.worker
            if worker is not None and deferred.finish_worker is not None:
                worker.include(commands.uncertainty)
                deferred.finish_worker()
            elif scope is not None and threading.current_thread() is scope.thread:
                scope.watch(commands.uncertainty)

    def _chain(self, commands: Sequence[str], token: AbstractToken, exception: Union[bool, BaseException, Type[BaseException]], *, defer_constructor: bool = False) -> List[RunResultProtocol]:
        with self._work(allow_closed=True, defer_constructor=defer_constructor) as started:
            if started:
                if not self._setting_up:
                    self._setup_results = []
                results: List[RunResultProtocol] = []
                for command in commands:
                    if self._token_active(token, pause=True):
                        step = self.run(command, token=token, exception=exception)
                    else:
                        step, = super().chain(command, token=SimpleToken(cancelled=True), exception=exception)
                        self._lease.cleanup.results += (step,)
                    results.append(step)
                    if isinstance(step, MutacompResult) and step._isolate_lost:
                        break
                return results
        return super().chain(*commands, token=token, exception=exception)

    def _paused_token_active(self, token: AbstractToken) -> bool:
        # Independent work can complete while the callback is deciding whether to continue.
        cleanup = self._lease.cleanup
        work = self._callback_work
        previous = work.cleanup, work.latest_cleanup
        failure: Optional[MutacompError] = None
        work.cleanup, work.latest_cleanup = cleanup, None
        try:
            work.depth = 0
            self._operations.release()
            try:
                return self._evaluate_token(token, cleanup=cleanup)
            except MutacompError as error:
                failure = error
                raise
            finally:
                self._operations.acquire()
                latest = work.latest_cleanup
                self._lease.cleanup = latest if latest is not None and latest.can_retry(failure) else cleanup
                work.depth = 1
        finally:
            work.cleanup, work.latest_cleanup = previous

    def _token_active(self, token: AbstractToken, *, pause: bool = False) -> bool:
        try:
            if pause and self._callback_work.depth == 1:
                return self._paused_token_active(token)
            return self._evaluate_token(token)
        except (MutacompError, InfrastructureError, CannotInstallDependencyError, NotSuccessfulRunError) as error:
            if self._callback_work.depth:
                self._check_chain_interruption(self._lease.cleanup.results, error)
            raise

    def _evaluate_token(self, token: AbstractToken, *, cleanup: Optional[_IsolateCleanup] = None) -> bool:
        if type(token) is DefaultToken:
            return bool(token)
        commands = _CallbackCommands(background=self._callback_work.worker is not None)
        try:
            with commands:
                return self._invoke_scope_callback(lambda: bool(token), commands)
        finally:
            operation = self._lease.cleanup if cleanup is None else cleanup
            operation.uncertainty.include(commands.uncertainty)
            if self._callback_work.worker is not None:
                operation.uncertainty.unconfirmed |= commands.completed_command

    def _raise_failed_step(self, error: Union[CannotInstallDependencyError, NotSuccessfulRunError]) -> NoReturn:
        step = error.result
        if isinstance(step, MutacompResult) and step._isolate_lost:
            interruption = self._chain_interruption(self._lease.cleanup.results)
            interruption.__cause__ = self._lease.loss
            self._lease.cleanup.interruption = interruption
            raise error from interruption
        raise error

    def _check_chain_interruption(self, results: Sequence[RunResultProtocol], error: BaseException) -> None:
        completed = tuple(results)
        cleanup = self._lease.cleanup
        if isinstance(error, InfrastructureError) and cleanup.has_unconfirmed_command(include_active=not self._defer_scope_retry()):
            unavailable = self._unconfirmed_command_error(error, completed)
            unavailable._work_origin = cleanup.work_origin
            raise unavailable from error
        if not completed or (isinstance(error, IsolateChainInterruptedError) and not self._lease.owns_error(error)):
            return
        if isinstance(error, (CannotInstallDependencyError, NotSuccessfulRunError)):
            cause = error.__cause__
            if isinstance(cause, IsolateChainInterruptedError) and self._lease.owns_error(cause):
                interruption = _with_results(cause, _merge_results(completed, cause.results))
                interruption._work_origin = cleanup.work_origin
                _copy_exception_links(interruption, cause, '__cause__', '__context__', '__suppress_context__', '__traceback__')
                replacement = _copy_exception(error)
                if replacement is not None:
                    _raise_replacement(replacement, error, interruption)
            return
        if not isinstance(error, MutacompError) or (isinstance(error, IsolateLostError) and not self._lease.owns_error(error)):
            interrupted = MutacompError('An external error interrupted the command sequence.')
            interrupted.results = completed
            raise interrupted from error
        if isinstance(error, IsolateLeaseExpiredError):
            return
        loss = error if isinstance(error, IsolateLostError) else error.__cause__
        if isinstance(loss, IsolateLostError) and self._lease.owns_error(loss) and not isinstance(error, IsolateChainInterruptedError):
            raise self._chain_interruption(completed) from error
        if self._lease.owns_error(error):
            origin = error._work_origin
            failed_at = error._work_failed_generation
            if failed_at is None and origin:
                failed_at = origin[0].generation
            if failed_at is not None and failed_at < cleanup.work_identity.generation and not _follows_work(error, cleanup):
                return
            interruption = _with_results(error, _merge_results(completed, error.results))
            interruption._work_origin = cleanup.work_origin
            _raise_replacement(interruption, error, error.__cause__)
        related_context = _follows_work(error, cleanup)
        if not error.results and (
            related_context or (error._from_operation and (
                isinstance(error, CancellationTimeoutError) or (isinstance(error, APIError) and _request_unavailable(error))
            ))
        ):
            # The prefix belongs to this call, even if the next state lookup happens during cleanup.
            interrupted = _with_results(error, completed)
            if related_context:
                self._lease.mark_error(interrupted)
            _raise_replacement(interrupted, error, error.__cause__)

    def _chain_interruption(self, completed: Sequence[RunResultProtocol]) -> IsolateChainInterruptedError:
        error = self._lease.mark_error(IsolateChainInterruptedError(completed))
        error._work_origin = self._lease.cleanup.work_origin
        return error

    def _unconfirmed_command_error(
        self, error: BaseException, completed: Tuple[RunResultProtocol, ...], *,
        message: str = 'The command outcome was unconfirmed when the operation stopped.',
    ) -> IsolateUnavailableError:
        unavailable = self._lease.mark_error(IsolateUnavailableError(message))
        later = error.results if isinstance(error, MutacompError) and self._lease.owns_error(error) else ()
        unavailable.results = _merge_results(completed, later)
        return unavailable

    def _review_retry_prefix(self, completed: Sequence[RunResultProtocol], expiry: IsolateLeaseExpiredError, verified: Dict[str, _CommandStatus]) -> bool:
        commands = [step for step in completed if isinstance(step, MutacompResult)]
        # The controller expires isolates before requesting watchdog cancellation.
        if any(step.id is not None and (
            step.status == 'cancelled' or step._cancellation_reported or expiry._confirms_expired_by(step._timeout_cancel_requested_at)
        ) for step in commands):
            return True
        for step in reversed(commands):
            if step.id is None:
                continue
            status = verified.get(step.id) or self._lease.command_status(
                step.id, report_denial=True, for_retry_prefix=True,
            )
            if status is not None and status.status == step.status:
                if (
                    status.cancellation_reported or expiry._confirms_expired_by(status.timeout_cancel_requested_at)
                    or self._lease.command_loss(status) is not None
                    or (step._cancellation_reported is None and status.cancellation_uncertain)
                ):
                    return True
                if status.cancellation_reported is not None:
                    verified[step.id] = status
            elif step._cancellation_reported is None:
                return True
        return False

    def _run(self, command: str, token: AbstractToken = DefaultToken()) -> MutacompResult:  # noqa: B008
        # Handle execution failures before throng applies the caller's unsuccessful-result policy.
        with self._work():
            if not self._setting_up:
                self._setup_results = []
            try:
                result = self._execute(command, token)
            except (MutacompError, InfrastructureError, CannotInstallDependencyError, NotSuccessfulRunError) as error:
                self._check_chain_interruption(self._lease.cleanup.results, error)
                raise
            if self._setting_up:
                self._setup_results.append(result)
                if result._isolate_lost:
                    raise self._chain_interruption(self._setup_results) from self._lease.loss
        return result

    def _execute(self, command: str, token: AbstractToken) -> MutacompResult:  # noqa: PLR0915
        self._check_before_work()
        if not isinstance(command, str) or not command.strip() or len(command) > 65536 or '\0' in command:
            raise ValueError('Command must be nonempty text of at most 65536 characters without NUL.')
        settings = self._api.settings
        for value in (command, settings.cwd, settings.image, *settings.env.keys(), *settings.env.values()):
            value.encode('utf-8')
        if not self._evaluate_token(token):
            skipped = MutacompResult(success=False, killed_by_token=True)
            self._lease.cleanup.results += (skipped,)
            return skipped
        pending: Optional[_Pending] = None
        status: Optional[str] = None
        accepted = False
        possibly_sent = False
        submission_failed = False
        cleanup = self._lease.cleanup
        previous_rejection = cleanup.request_error
        earlier_unconfirmed = cleanup.uncertainty.unconfirmed
        callback = _CallbackCommands.current()
        nested = _CallbackCommands.watch_nested_command(self._scope_reports)
        unconfirmed = True
        ran = False

        def record_send(sent_at: Optional[float]) -> None:
            # Keep this command unresolved until it is rejected or its result is recorded.
            nonlocal possibly_sent
            possibly_sent = sent_at is not None
            cleanup.uncertainty.unconfirmed = earlier_unconfirmed or possibly_sent

        def clear_pending() -> None:
            try:
                self._lease.set_pending(None)
            finally:
                if pending is not None:
                    cleanup.uncertainty.watch_callback(pending.callback_uncertainty)
                    if nested is not None:
                        nested.watch_callback(pending.callback_uncertainty)

        try:
            try:
                reply = self._lease.request('commands', key=uuid4().hex, on_possible_send=record_send, payload={
                    'command': command, 'shell': settings.shell, 'cwd': settings.cwd,
                    'env': settings.env, 'timeout_seconds': settings.command_timeout,
                })
                accepted = True
                payload = reply.mapping()
                addressed = _check_operation_target(payload, self._id)
                pending = _Pending(identifier(payload.get('id')), token, addressed=addressed)
                accepted_status = _addressed_status(payload, reply, self._lease.server_clock)
                if accepted_status is not None:
                    self._lease.observe_command_status(pending, accepted_status)
                if pending.terminal_status is None:
                    pending.deadline = reply.watchdog_deadline(when(payload.get('queued_deadline'))) + settings.command_timeout
                    self._lease.set_pending(pending)
                status, result_payload = self._await_command(pending)
            except BaseException as error:
                submission_failed = True
                if isinstance(error, MutacompError):
                    error._work_origin = cleanup.work_origin
                if pending is not None and pending.terminal_status is None and not cleanup.expiry_checked:
                    self._lease.drain_cancellation(pending)
                    self._lease.abort(pending)
                rejection = cleanup.request_error if pending is None else None
                submission_error = rejection if rejection is not None and rejection is not previous_rejection else error
                unconfirmed = (accepted or possibly_sent) and not self._can_exclude_execution(submission_error, pending, status, accepted=accepted)
                cleanup.uncertainty.unconfirmed = earlier_unconfirmed or unconfirmed
                quota_rejected = isinstance(error, APIError) and error._command_quota_exceeded and not error._earlier_attempt_uncertain
                if not quota_rejected and (pending is None or pending.terminal_status is None or (isinstance(error, ProtocolError) and error._conflicting_operation)):
                    self._lease.fail(error)
                raise
            finally:
                clear_pending()
            result = self._result(pending.identifier, status, result_payload, pending)
            ran = not (
                status == 'timed_out' and (callback is not None or nested is not None)
                and self._lease.timed_out_before_dispatch(pending, look_up=True)
            )
            unconfirmed = False
        except BaseException as error:
            if isinstance(error, MutacompError):
                error._work_origin = cleanup.work_origin
            if not submission_failed:
                unconfirmed = (accepted or possibly_sent) and not self._can_exclude_execution(error, pending, status, accepted=accepted)
            elif pending is not None and (pending.dispatched or pending.cancellation_reported):
                unconfirmed = True
            cleanup.uncertainty.unconfirmed = earlier_unconfirmed or unconfirmed
            raise
        finally:
            if nested is not None:
                nested.finish(unconfirmed, ran=ran)
        cleanup.results += (result,)
        cleanup.uncertainty.unconfirmed = earlier_unconfirmed
        if callback is not None:
            callback.completed_command |= ran
        return result

    def _can_exclude_execution(
        self, failure: BaseException, pending: Optional[_Pending], status: Optional[str], *, accepted: bool,
    ) -> bool:
        if isinstance(failure, ProtocolError) or status not in (None, 'timed_out'):
            return False
        if pending is None:
            return (
                not accepted and isinstance(failure, APIError) and not failure._earlier_attempt_uncertain
                and (not isinstance(failure, ServerUnavailableError) or failure._possibly_sent_at is None)
            )
        receipt = pending.terminal_status
        result_unavailable = (
            (isinstance(failure, APIError) and _request_unavailable(failure))
            or (isinstance(failure, IsolateUnavailableError) and isinstance(failure.__cause__, IsolateLostError))
        )
        can_look_up = result_unavailable and (status == 'timed_out' or (receipt is not None and receipt.status == 'timed_out'))
        return self._lease.timed_out_before_dispatch(pending, look_up=can_look_up)

    def _poll_outcome(self, method: str, path: str, *, payload: Optional[Dict[str, object]] = None, pending: Optional[_Pending] = None, read_after_close: bool = False) -> Union[Tuple[Reply, Optional[MutacompError]], MutacompError]:
        attempts: Optional[int] = None
        try:
            self._check_alive(refresh_loss=False)
        except IsolateClosedError as error:
            loss = self._lease.loss
            terminal_known = pending is not None and pending.terminal_status is not None
            if loss is None and not (terminal_known or read_after_close):
                return error
            failure: MutacompError = loss or error
        except (APIError, CancellationTimeoutError, IsolateLostError, ProtocolError, _LeaseStateUnconfirmedError) as error:
            failure = error
        else:
            try:
                return self._api.request(method, path, payload=payload), None
            except APIError as error:
                if not _request_unavailable(error):
                    raise
                worker_failure = self._lease.failure or (pending.cancel_error if pending is not None else None)
                if not isinstance(worker_failure, (APIError, CancellationTimeoutError, IsolateLostError, ProtocolError, _LeaseStateUnconfirmedError)):
                    return error
                failure = worker_failure
                # Lease failure permits one final observation in addition to any unused attempts.
                attempts = max(1, self._api.settings.retry_attempts + 1 - error._attempt_count)
        if isinstance(failure, APIError) and failure.status_code == 401:
            raise failure
        # An accepted operation can have a terminal result even when its lease worker stops.
        terminal_known = pending is not None and pending.terminal_status is not None
        # A failed deadline cancellation belongs to completion attribution, not to a poll whose
        # result read is still working; a failed token cancellation must keep failing the run.
        cancel_only = (
            not terminal_known
            and self._lease.failure is None
            and isinstance(failure, ServerUnavailableError)
            and pending is not None
            and pending.cancel_source == 'deadline'
        )
        try:
            reply = self._api.request(method, path, payload=payload, attempts=attempts if terminal_known else 1)
        except APIError as error:
            if not _request_unavailable(error):
                raise
            failure = _prefer_new_diagnosis(self._lease.loss, failure)
            failure.__cause__ = error
            return failure
        if cancel_only and pending is not None:
            # The refused cancellation woke this poll through the one-way latch. Consume the
            # stale wake so the caller paces the next poll instead of spinning on it; a lost
            # wake is harmless because each iteration re-checks state and self-paces.
            with self._lease.lock:
                pending.changed.clear()
        return reply, None if cancel_only else failure

    def _await_command(self, pending: _Pending) -> Tuple[str, Dict[str, object]]:
        command_id = pending.identifier
        final_failure: Optional[MutacompError] = None
        try:
            while True:
                terminal = pending.terminal_status
                try:
                    outcome = self._poll_outcome(
                        'POST', 'commands/results', payload={'ids': [command_id]}, pending=pending, read_after_close=pending.addressed,
                    )
                    if isinstance(outcome, MutacompError):
                        failure: Optional[MutacompError] = outcome
                    else:
                        reply, failure = outcome
                        result = self._terminal_result(pending, reply, terminal)
                        if result is not None:
                            return result
                except (APIError, ProtocolError) as error:
                    self._diagnose_result_error(pending, error)
                    raise
                if terminal is None and pending.terminal_status is not None:
                    continue  # A cancel response can confirm completion while a result poll is in flight.
                if terminal is not None and failure is not None:
                    raise self._lease.reconcile_loss(failure) or failure
                if final_failure is not None:
                    latest = failure if isinstance(failure, IsolateLostError) else final_failure
                    raise _prefer_new_diagnosis(self._lease.loss, latest)
                if failure is None:
                    poll_interval = float(self._api.settings.poll_interval)
                    now = time.perf_counter()
                    wait_for = poll_interval
                    if pending.cancel_deadline is not None:
                        wait_for = min(wait_for, max(0.0, pending.cancel_deadline - now))
                    else:
                        wait_for = min(wait_for, max(0.0, pending.deadline - now))
                    if wait_for <= 0:
                        wait_for = min(poll_interval, 0.01) if poll_interval > 0 else 0.01
                    pending.changed.wait(wait_for)
                    continue
                final_failure = self._reconcile_command(pending, failure)
                if isinstance(final_failure, IsolateLostError):
                    final_failure = self._lease.recheck_loss(final_failure)
        except IsolateLostError as loss:
            if isinstance(loss, IsolateLeaseExpiredError) and pending.terminal_status is None:
                return self._resolve_expired_command(pending, loss)
            raise IsolateUnavailableError(_COMMAND_OUTCOME_UNAVAILABLE) from loss

    def _terminal_result(self, pending: _Pending, reply: Reply, terminal: Optional[_CommandStatus]) -> Optional[Tuple[str, Dict[str, object]]]:
        row = _command_entry(reply, pending.identifier, self._id)
        status = text(row.get('status'))
        if terminal is not None and status != terminal.status:
            raise _operation_mismatch('The result contradicts the confirmed terminal command status.')
        if status in TERMINAL:
            result = object_value(row.get('result'))
            if identifier(result.get('command_id')) != pending.identifier:
                raise _operation_mismatch('Terminal result belongs to a different command.')
            if status == 'completed':
                pending.dispatched = True
            pending.result_observed_at = reply.headers_at
            return status, result
        if status not in PENDING or row.get('result') is not None:
            raise ProtocolError('Invalid command status/result combination.')
        if status in DISPATCHED:
            pending.dispatched = True
        return None

    def _resolve_expired_command(self, pending: _Pending, expiry: IsolateLeaseExpiredError) -> Tuple[str, Dict[str, object]]:
        resolution = self._lease.finish_expiry_check(expiry)
        if not self._lease.destruction_accepted and pending.terminal_status is None:
            self._lease.abort(pending)
        # Cleanup can finish while a terminal result becomes available for the original command.
        terminal_before_read = pending.terminal_status
        result = self._final_command_result(pending, terminal_before_read)
        if result is not None and result[0] != 'cancelled':
            return result
        if pending.terminal_status is None:
            self._observe_command_status(pending)
        if result is not None:
            return result
        terminal = pending.terminal_status
        if terminal_before_read is None and terminal is not None:
            result = self._final_command_result(pending, terminal)
            if result is not None:
                return result
        resolution = _prefer_new_diagnosis(self._lease.loss, resolution)
        denial = pending.status_denial
        if isinstance(resolution, IsolateLeaseExpiredError) and pending.terminal_status is None and denial is not None:
            self._lease._resolve_expiry_denial(resolution, denial)
            raise denial from resolution
        if not isinstance(resolution, IsolateLostError):
            raise resolution from expiry
        raise IsolateUnavailableError(_COMMAND_OUTCOME_UNAVAILABLE) from resolution

    def _final_command_result(self, pending: _Pending, terminal: Optional[_CommandStatus]) -> Optional[Tuple[str, Dict[str, object]]]:
        try:
            reply = self._api.request('POST', 'commands/results', payload={'ids': [pending.identifier]}, attempts=1 if terminal is None else None)
            return self._terminal_result(pending, reply, terminal)
        except (APIError, ProtocolError) as error:
            if isinstance(error, ProtocolError) or not _request_unavailable(error):
                self._diagnose_result_error(pending, error)
                raise
            return None

    def _observe_command_status(self, pending: _Pending) -> None:
        with self._lease.lock:
            cancel_sent_at = pending.cancel_sent_at if pending.cancel_sent_at is not None else pending.token_cancel_attempt_at
        try:
            status = self._lease.command_status(pending.identifier, cancel_sent_at=cancel_sent_at, report_denial=True)
        except (InvalidTokenError, PermissionDeniedError) as denial:
            pending.status_denial = denial
            return
        if status is not None:
            pending.status_denial = None
            self._lease.observe_command_status(pending, status)

    def _diagnose_result_error(self, pending: _Pending, error: Union[APIError, ProtocolError]) -> None:
        if (isinstance(error, APIError) and error.status_code != 422) or (isinstance(error, ProtocolError) and error._conflicting_operation):
            return
        # The status can confirm completion independently of the unavailable result body.
        if pending.terminal_status is None:
            self._observe_command_status(pending)
        if pending.terminal_status is not None:
            loss = self._lease.reconcile_loss()
            if loss is not None:
                raise error from loss

    def _reconcile_command(self, pending: _Pending, failure: MutacompError) -> Optional[IsolateLostError]:
        self._observe_command_status(pending)
        if pending.terminal_status is not None:
            return None
        self._lease.drain_cancellation(pending)
        if pending.terminal_status is not None:
            return None
        loss = self._lease.loss
        if isinstance(loss, IsolateLeaseExpiredError):
            return loss  # DELETE can withdraw queued work without attributing it to a user.
        self._lease.abort(pending)
        if pending.terminal_status is not None:
            return None
        outcome = self._lease.reconcile_loss(failure) or failure
        if isinstance(outcome, IsolateLostError) and (isinstance(outcome, IsolateLeaseExpiredError) or not isinstance(failure, IsolateLostError)):
            return outcome  # Use the original command ID after newly confirmed loss or before an expiry retry.
        raise outcome

    def _command_result_loss(self, status: str, error: Optional[str], pending: _Pending) -> Tuple[Optional[IsolateLostError], Optional[str]]:
        cancellation = pending.cancellation
        if status == 'isolate_failed':
            loss = command_isolate_failure(status, error)
        else:
            confirmed = pending.terminal_status
            with self._lease.lock:
                token_at = pending.token_cancellation_at() if status == 'cancelled' else None
            needs_status = status == 'cancelled' or pending.cancel_error is not None or self._lease.failure is not None
            if token_at is not None or (confirmed is None and cancellation is None and needs_status):
                latest = self._lease.command_status(pending.identifier, cancel_sent_at=token_at if token_at is not None else pending.cancel_sent_at)
                if latest is not None and latest.status == status:
                    confirmed = latest
            if confirmed is not None and confirmed.status == status:
                with self._lease.lock:
                    pending.observe_cancellation(confirmed)
                if confirmed.cancel_reason:
                    cancellation = confirmed
            loss = None if cancellation is None else self._lease.command_loss(cancellation)
        if loss is not None:
            self._lease.fail(loss)
        return loss, None if cancellation is None else cancellation.cancel_reason

    def _result(self, command_id: str, status: str, payload: Dict[str, object], pending: _Pending) -> MutacompResult:
        if type(payload.get('success')) is not bool:
            raise ProtocolError('Invalid command result success flag.')
        code = payload.get('returncode')
        if code is not None and type(code) is not int:
            raise ProtocolError('Invalid command return code.')
        if payload['success'] is True and (status != 'completed' or code != 0):
            raise ProtocolError('The command success flag contradicts its terminal outcome.')
        error = optional_text(payload.get('error'))
        output_bytes: Optional[bytes] = None
        error_bytes: Optional[bytes] = None
        log_failure: Optional[MutacompError] = None
        try:
            stdout = optional_text(payload.get('stdout'))
            stderr = optional_text(payload.get('stderr'))
            stdout_id = payload.get('stdout_artifact_id')
            stderr_id = payload.get('stderr_artifact_id')
            if stdout_id is not None:
                output_bytes = self._api.download('artifacts/' + identifier(stdout_id) + '/content')
                stdout = output_bytes.decode('utf-8', 'replace')
            if stderr_id is not None:
                error_bytes = self._api.download('artifacts/' + identifier(stderr_id) + '/content')
                stderr = error_bytes.decode('utf-8', 'replace')
        except (APIError, ProtocolError) as log_error:
            log_failure = log_error
        finally:
            cancellation_done = self._lease.drain_cancellation(pending, wait=status != 'completed')
            loss, cancel_reason = self._command_result_loss(status, error, pending)
        if log_failure is not None:
            cause = loss or self._lease.reconcile_loss(log_failure)
            if cause is not None:
                raise log_failure from cause
            raise log_failure
        with self._lease.lock:
            killed_by_token = (
                status == 'cancelled' and loss is None and pending.token_cancellation_at() is not None
                and cancel_reason != 'isolate_deleted' and (pending.cancel_source == 'token' or cancel_reason == 'user')
            )
            receipt = pending.terminal_status
            cancellation_known = (
                (cancellation_done and pending.cancel_sent_at is None) or (
                    receipt is not None and receipt.status == status and receipt.cancellation_reported is not None
                    and (not receipt.cancellation_uncertain or (cancellation_done and pending.cancel_found_terminal))
                )
            )
            cancellation_reported = pending.cancellation_reported or (False if cancellation_known else None)
        result = MutacompResult(
            success=payload['success'] is True, returncode=code, stdout=stdout, stderr=stderr,
            id=command_id, status=status, error=error,
            killed_by_token=killed_by_token,
            stdout_bytes=output_bytes, stderr_bytes=error_bytes,
        )
        result._isolate_lost = loss is not None
        lease_loss = self._lease.loss
        if not result._isolate_lost and status in ('cancelled', 'timed_out') and isinstance(lease_loss, IsolateLeaseExpiredError):
            diagnosis = self._lease.recheck_loss(lease_loss) if lease_loss._evidence in INFERRED_EXPIRY else lease_loss
            result._isolate_lost = isinstance(diagnosis, IsolateLostError) and diagnosis._evidence not in INFERRED_EXPIRY
        result._cancellation_reported = cancellation_reported
        result._timeout_cancel_requested_at = pending.timeout_cancel_requested_at
        return result

    def read(self) -> bytes:
        with self._work(read_only=True):
            self._check_before_work(read_only=True)
            try:
                reply = self._lease.request('snapshots', key=uuid4().hex)
                operation = reply.mapping()
                accepted_on_isolate = _check_operation_target(operation, self._id, kind='snapshot')
                operation_id = identifier(operation.get('id'))
                deadline = time.perf_counter() + self._api.settings.operation_timeout
                payload = operation if operation.get('status') in ('completed', 'failed', 'obsolete') else None
                failure: Optional[MutacompError] = None
                final_failure: Optional[MutacompError] = None
                while True:
                    if payload is None:
                        outcome = self._poll_outcome('GET', 'operations/' + operation_id, read_after_close=accepted_on_isolate)
                        if isinstance(outcome, MutacompError):
                            failure = outcome
                        else:
                            reply, failure = outcome
                            payload = reply.mapping()
                            if identifier(payload.get('id')) != operation_id:
                                raise ProtocolError('Snapshot response belongs to a different operation.')
                            _check_operation_target(payload, self._id, kind='snapshot')
                    if payload is not None:
                        status = text(payload.get('status'))
                        if status == 'completed':
                            return self._api.download('artifacts/' + identifier(payload.get('artifact_id')) + '/content')
                        if status in ('failed', 'obsolete'):
                            self._raise_snapshot_failure(payload, status, failure, reply)
                        if status not in ('pending', 'dispatched', 'accepted'):
                            raise ProtocolError('Invalid snapshot operation status.')
                    if final_failure is not None:
                        latest = failure if isinstance(failure, IsolateLostError) else final_failure
                        raise _prefer_new_diagnosis(self._lease.loss, latest)
                    if failure is not None:
                        final_failure = self._reconcile_snapshot(failure)
                        payload = None
                        continue
                    remaining = deadline - time.perf_counter()
                    if remaining > 0:
                        self._lease.stop.wait(min(float(self._api.settings.poll_interval), remaining))
                    # A pending response that started before lease failure still needs a final lookup.
                    if time.perf_counter() >= deadline and not self._lease.stop.is_set():
                        raise OperationTimeoutError('Timed out waiting for the snapshot.')
                    payload = None
            except IsolateLostError as error:
                self._lease.fail(error)
                raise

    def _reconcile_snapshot(self, failure: MutacompError) -> MutacompError:
        loss = self._lease.reconcile_loss(failure)
        if isinstance(loss, IsolateLeaseExpiredError):
            resolved = self._lease.recheck_loss(loss)
            return self._lease.finish_expiry_check(resolved) if isinstance(resolved, IsolateLeaseExpiredError) else resolved
        state_failure = loss or self._lease.failure
        if isinstance(state_failure, (IsolateLostError, _LeaseStateUnconfirmedError)) and not isinstance(failure, (IsolateLostError, _LeaseStateUnconfirmedError)):
            return state_failure
        raise loss or failure

    def _raise_snapshot_failure(self, payload: Dict[str, object], status: str, failure: Optional[MutacompError], reply: Reply) -> NoReturn:
        snapshot_failure = IsolateUnavailableError('The snapshot operation failed.')
        if (
            status == 'failed' and 'isolate_id' in payload and payload.get('kind') == 'snapshot'
            and payload.get('finished_at') is not None
        ):
            when(payload['finished_at'])
            raise snapshot_failure
        closed = self._closed_error()
        if status == 'obsolete' and 'isolate_id' in payload:
            reason = payload.get('error')
            loss = isolate_failure(reason)
            # Our own DELETE marks the outstanding snapshot obsolete without setting an error.
            has_failure_reason = isinstance(reason, str) and bool(reason)
            observed_at = reply.event_observed_by(payload.get('finished_at'), self._lease.server_clock)
            if loss is None and payload.get('kind') == 'snapshot' and (has_failure_reason or not self._lease.could_have_deleted(observed_at)):
                loss = IsolateLostError('The API invalidated the snapshot after losing the isolate.')
                if not has_failure_reason and not self._lease.finished_before_inferred_expiry(payload.get('finished_at')):
                    loss._evidence = _LossEvidence.UNATTRIBUTED_DESTRUCTION
            if loss is not None:
                self._lease.fail(loss)
        if closed is not None:
            raise self._lease.loss or closed
        known_loss = self._lease.loss
        if self._lease.cleanup.expiry_checked:
            raise known_loss or failure or snapshot_failure
        if isinstance(known_loss, IsolateLeaseExpiredError):
            raise self._lease.recheck_loss(known_loss)
        self._lease.raise_failure(failure or snapshot_failure)

    def install(self, *packages: str, token: AbstractToken = DefaultToken()) -> None:  # noqa: B008
        with self._work():
            self._check_before_work()
            for package in packages:
                if not self._token_active(token):
                    raise InterruptedInstallationError('Package installation was canceled.')
                if not package.strip() or '\0' in package:
                    raise ValueError('Package names must be nonempty strings without NUL.')
                command = _PIP_INSTALL + shlex.quote(package)
                result = self.run(command, token=token)
                if isinstance(result, MutacompResult) and result.killed_by_token:
                    raise InterruptedInstallationError('Package installation was canceled.')
                if not result.success:
                    self._raise_failed_step(CannotInstallDependencyError(f'The installation of package {package!r} failed (command: {command!r}).', result))
                if isinstance(result, MutacompResult) and result._isolate_lost:
                    raise self._chain_interruption(self._lease.cleanup.results) from self._lease.loss

    def get_benchmarks(self) -> Benchmarks:
        with self._work(read_only=True):
            self._check_before_work(read_only=True)
            try:
                rows = self._api.request('GET', 'computers/' + self._computer_id + '/benchmark-results?latest_only=true').array()
                known: Dict[str, BenchmarkResult] = {}
                versions = set()
                for raw in rows:
                    row = object_value(raw)
                    if identifier(row.get('computer_id')) != self._computer_id:
                        raise ProtocolError('Benchmark belongs to a different computer.')
                    version = text(row.get('benchmarker_version'))
                    try:
                        Version.parse(version)
                    except ValueError:
                        raise ProtocolError('Invalid benchmark version.') from None
                    versions.add(version)
                    name = text(row.get('benchmark_name'))
                    measurement = BenchmarkResult(
                        number=number(row.get('number')),
                        when=when(row.get('created_at')),
                        benchmarker_version=version,
                        # The API does not expose a Raspberry Pi 5 reference ratio yet.
                        equivalent=None,
                    )
                    if name in ('single_core', 'multi_core'):
                        if name in known:
                            raise ProtocolError('Duplicate benchmark measurement.')
                        known[name] = measurement
                if len(versions) > 1:
                    raise ProtocolError('Latest benchmark results mix different versions.')
                return Benchmarks(
                    single_core=known.get('single_core'),
                    multi_core=known.get('multi_core'),
                    # Nothing can be aggregated while per-benchmark equivalents are absent.
                    equivalent=None,
                )
            except MutacompError as error:
                raise MetadataError('Could not retrieve valid benchmark metadata.') from error
