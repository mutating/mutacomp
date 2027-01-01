"""Negotiate a data path for each allocation while keeping the manager local."""

import hashlib
import sys
import time
from contextlib import closing, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import (
    Callable,
    Dict,
    List,
    Optional,
    Tuple,
    Type,
    TypeVar,
    Union,
    cast,
)
from uuid import uuid4

from cantok import AbstractToken, DefaultToken
from throng import AbstractManager
from throng.abstracts.abstract_manager import ContextIsolateManager
from throng.abstracts.pool.pool import IsolatePool
from throng.abstracts.results import RunResultProtocol
from throng.errors import (
    InfrastructureError,
    InterruptedInstallationError,
    PreparationCommandFailedError,
)

from mutacomp.api import API, Reply
from mutacomp.auth import Credentials, validate_token
from mutacomp.callbacks import managed_call, record_callback_loss, token_allows
from mutacomp.errors import (
    APIError,
    ChannelProtocolError,
    InvalidTokenError,
    IsolateLostError,
    KeyringError,
    MissingTokenError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    StateError,
    UnconfirmedResponseError,
)
from mutacomp.isolate import (
    ExceptionPolicy,
    MutacompIsolate,
    _Attempt,
    _merge_results,
    with_command_policy,
)
from mutacomp.lease import Lease
from mutacomp.models import Status
from mutacomp.protocol import identifier
from mutacomp.settings import Settings, _timeout
from mutacomp.state import read_state
from mutacomp.transfer import (
    Transfer,
    check_allocation,
    remaining,
)

_Result = TypeVar('_Result')
_Timeouts = Tuple[Optional[int], Optional[int]]


@dataclass
class _Allocation:
    timeouts: _Timeouts
    allocated: bool = False

    def budgets(self, settings: Settings) -> Tuple[int, int]:
        provisioning, transfer = self.timeouts
        return provisioning or settings.provisioning_timeout, transfer or settings.transfer_timeout


def _validate_timeouts(overrides: _Timeouts) -> None:
    if any(value is not None and not _timeout(value) for value in overrides):
        raise ValueError('Allocation timeouts must be integers between 1 and 86400 seconds.')


class _AllocationUnavailableError(ServerUnavailableError, InfrastructureError):
    """Throng pools retain only the last allocation or execution failure."""


class _PreflightProtocolError(ProtocolError, InfrastructureError):
    """Keep malformed preflight replies retryable even in a replacement pool worker."""


def _can_replay(failure: Optional[BaseException], attempt: _Attempt) -> bool:
    # A fresh key could duplicate an uncertain reservation. A loss from a
    # callback belongs to another operation, so replaying this one cannot fix it.
    if not isinstance(failure, InfrastructureError):
        return False
    if isinstance(failure, APIError) and failure.idempotency_key is not None:
        return False
    if isinstance(failure, IsolateLostError) and failure._callback_origin is not None:
        return False
    # A queued observer may report the same channel loss while the
    # original caller is waiting for the token worker to finish.
    observed = attempt.loss.error
    return observed is None or (
        observed._already_lost
        and isinstance(failure, IsolateLostError)
        and failure._loss_owner is not None
        and observed._loss_owner is failure._loss_owner
    )


class _MutacompScope(ContextIsolateManager):
    manager: 'MutacompManager'
    _timeouts: _Timeouts = (None, None)
    _finished = False

    def __call__(self, token: AbstractToken = DefaultToken(), state: Optional[bytes] = None, *, provisioning_timeout: Optional[int] = None, transfer_timeout: Optional[int] = None) -> '_MutacompScope':  # noqa: B008
        super().__call__(token, state)
        self._timeouts = (provisioning_timeout, transfer_timeout)
        return self

    def __enter__(self) -> MutacompIsolate:
        token = self.token if self.token is not None else DefaultToken()
        state = self.state if self.state is not None else self.manager._read_for_transfer(token, self._timeouts)
        # Keep throng's get(state, token) call for managers that measure allocations.
        options = {name: value for name, value in zip(('provisioning_timeout', 'transfer_timeout'), self._timeouts) if value is not None}
        self.isolate = self.manager.get(state, token=token, **options)
        self.isolate._scoped = True
        return self.isolate

    def __exit__(self, exc_type: Optional[Type[BaseException]], exc_value: Optional[BaseException], traceback: Optional[TracebackType]) -> None:
        # A temporary API outage on cleanup must not hide an already received
        # result or an execution failure. The lease will expire independently.
        # Disposal clears detached receipts. Keep only the one needed if
        # DELETE fails while this exception is leaving the scope.
        cleanup = failed = None
        managed = False
        try:
            try:
                isolate = cast(Optional[MutacompIsolate], self.isolate)
                if isolate is not None:
                    managed = isolate._attempt is not None
                    if isolate._attempt is not None and not _can_replay(exc_value, isolate._attempt):
                        # Only an operation that can be retried needs the initial tar.
                        # A late cleanup failure must not replay completed work.
                        self._finished = True
                        self.state = None
                    isolate._attempt = None
                    if exc_value is not None:
                        failed = isolate._failure_report(exc_value)
            finally:
                # An interruption in the lookup must survive cleanup, even if
                # DELETE fails. Decide how to handle its error after the finally.
                try:
                    super().__exit__(exc_type, exc_value, traceback)
                except APIError as failure:
                    cleanup = failure
            if cleanup is None:
                return
            if isinstance(cleanup, ServerUnavailableError):
                # A suppressed DELETE error can retain the whole output via its traceback.
                cleanup.results = ()
                return
            # DELETE cannot resolve a missing reply on another isolate.
            # A past loss reused as an exit policy describes a known result.
            if isinstance(exc_value, IsolateLostError) and (exc_value._loss_owner or exc_value._callback_origin):
                if failed is None or not failed.exit_policy:
                    return
            if failed is not None:
                # A worker reports only its own call. The manager's DELETE also
                # owns setup and earlier commands. A manual scope uses just the failed call.
                cleanup.results = _merge_results(cleanup.results, failed.results) if managed else failed.results
            raise cleanup
        finally:
            # The traceback points back here, including the scope and receipts.
            del cleanup


class MutacompManager(AbstractManager):
    def __init__(self, path: Union[str, Path] = '.', exclude: Optional[List[str]] = None, prepare: Optional[List[str]] = None, packages: Optional[List[str]] = None, *, settings: Optional[Settings] = None) -> None:
        super().__init__(path, exclude, prepare, packages)
        self.settings = settings if settings is not None else Settings()
        self._credentials = Credentials(self.settings)
        self._packing_limit: ContextVar[int] = ContextVar('packing_limit', default=sys.maxsize)
        self._allocation: ContextVar[_Allocation] = ContextVar('allocation')

    def init(self) -> None:
        self._credentials.init()

    def read(self) -> bytes:
        # Explicit reads stay local, including callers preparing state offline.
        limit = min(self.settings.max_artifact_bytes or sys.maxsize, self._packing_limit.get())
        return read_state(self.path, self.exclude, limit)

    def _read_for_transfer(self, token: AbstractToken, timeouts: _Timeouts) -> bytes:
        _validate_timeouts(timeouts)
        # Cap the tar before copying potentially sparse files. Allocation
        # rechecks the policy because a large snapshot can take a long time.
        check_allocation(token)
        # Interactive setup must not be repeated by an allocation retry.
        credential = self._credential()
        try:
            with closing(API(self.settings, credential)) as api:
                limit = self._artifact_limit(api)
        except ServerUnavailableError as error:
            raise _AllocationUnavailableError(str(error), error.status_code, error.idempotency_key) from error
        except ProtocolError as error:
            raise _PreflightProtocolError(str(error)) from error
        check_allocation(token)
        context = self._packing_limit.set(limit)
        try:
            return self.read()
        finally:
            self._packing_limit.reset(context)

    def pool(self, *, size: int, reuse: bool, state: Optional[bytes] = None, infrastructure_retries: int = 3, exit_fast_if_exception: Union[bool, Type[BaseException]] = True, indicate_fast_exit: Union[bool, Type[BaseException]] = True, original_exit_exception_wins: bool = True) -> IsolatePool:  # noqa: PLR0913
        # Throng otherwise calls read() before creating workers. Leave invalid
        # options to throng's validation without reading files or requesting a token.
        if state is None and size > 0 and infrastructure_retries > 0:
            state = self._read_for_transfer(DefaultToken(), (None, None))
        return super().pool(
            size=size, reuse=reuse, state=state, infrastructure_retries=infrastructure_retries,
            exit_fast_if_exception=exit_fast_if_exception, indicate_fast_exit=indicate_fast_exit,
            original_exit_exception_wins=original_exit_exception_wins,
        )

    def get_python(self) -> str:
        return self.settings.python

    @property
    def scope(self) -> _MutacompScope:
        return _MutacompScope(self)

    def _execute(self, operation: Callable[[MutacompIsolate], _Result], token: AbstractToken, retries: int, state: Optional[bytes], timeouts: _Timeouts) -> _Result:
        scope = self.scope(token, state, provisioning_timeout=timeouts[0], transfer_timeout=timeouts[1])
        try:
            return managed_call(lambda: self._attempts(operation, token, retries, scope, timeouts))
        finally:
            # A retained exception may keep the entire retry stack alive.
            scope.state = None

    def _attempts(self, operation: Callable[[MutacompIsolate], _Result], token: AbstractToken, retries: int, scope: _MutacompScope, timeouts: _Timeouts) -> _Result:
        if not isinstance(retries, int) or retries < 0:
            raise ValueError(f'infrastructure_retries must be a non-negative integer, got {retries!r}.')
        # Insertion order gives the first unresolved loss. None means setup.
        pending: Dict[Optional[int], IsolateLostError] = {}
        result: Optional[_Result] = None
        first: Optional[Exception] = None
        try:
            while True:
                attempt = _Attempt(pending)
                try:
                    # Reuse the exact initial snapshot on every retry.
                    if scope.state is None:
                        scope.state = self._read_for_transfer(token, timeouts)
                    with scope as isolate:
                        if not retries:
                            # Restore is complete and there is no further attempt.
                            scope.state = None
                        pending.pop(None, None)
                        isolate._attempt = attempt
                        try:
                            isolate._series.managed = isolate._cleanup_results
                            isolate._series.step = 0
                            result = operation(isolate)
                        finally:
                            isolate._series.step = None
                            isolate._series.managed = None
                except Exception as failure:
                    if retries and not scope._finished and _can_replay(failure, attempt):
                        if isinstance(failure, IsolateLostError):
                            attempt.remember_loss(failure, token)
                        try:
                            retry = token_allows(token)
                        except Exception as callback_error:
                            if isinstance(callback_error, IsolateLostError) and not pending:
                                raise
                            raise next(iter(pending.values()), failure) from callback_error
                        if retry:
                            retries -= 1
                            continue
                    first = next(iter(pending.values()), failure)
                    if first is not failure:
                        raise first from failure
                    raise
                finally:
                    # Break the callback error's cycle through this attempt,
                    # even if a user interrupt takes priority over the error.
                    attempt.loss.error = None
                # A cancelled token may return normally before reaching the lost step.
                if pending:
                    raise next(iter(pending.values()))
                return result
        finally:
            # Do not keep the error alive through its own traceback.
            pending.clear()
            del result, first

    def run(self, command: str, token: AbstractToken = DefaultToken(), exception: ExceptionPolicy = False, infrastructure_retries: int = 3, state: Optional[bytes] = None, *, provisioning_timeout: Optional[int] = None, transfer_timeout: Optional[int] = None) -> RunResultProtocol:  # noqa: B008, PLR0913
        def invoke(policy: ExceptionPolicy) -> RunResultProtocol:
            return self._execute(
                lambda isolate: isolate.run(command, token=token, exception=policy),
                token, infrastructure_retries, state, (provisioning_timeout, transfer_timeout),
            )

        try:
            return with_command_policy(exception, invoke)
        finally:
            del exception

    def chain(self, *commands: str, token: AbstractToken = DefaultToken(), exception: ExceptionPolicy = False, infrastructure_retries: int = 3, state: Optional[bytes] = None, provisioning_timeout: Optional[int] = None, transfer_timeout: Optional[int] = None) -> List[RunResultProtocol]:  # noqa: B008, PLR0913
        def invoke(policy: ExceptionPolicy) -> List[RunResultProtocol]:
            return self._execute(
                lambda isolate: isolate.chain(*commands, token=token, exception=policy),
                token, infrastructure_retries, state, (provisioning_timeout, transfer_timeout),
            )

        try:
            return with_command_policy(exception, invoke)
        finally:
            del exception

    def get(self, state: bytes, token: AbstractToken = DefaultToken(), *, provisioning_timeout: Optional[int] = None, transfer_timeout: Optional[int] = None) -> MutacompIsolate:  # noqa: B008
        overrides = (provisioning_timeout, transfer_timeout)
        _validate_timeouts(overrides)
        # Throng calls _get without keyword overrides. Scope them to this one get,
        # including a nested allocation from a token callback on the same thread.
        allocation = _Allocation(overrides)
        context = self._allocation.set(allocation)
        try:
            isolate = cast(MutacompIsolate, super().get(state, token=token))
            try:
                isolate._check_alive()
                isolate._prepared.append(tuple(isolate._cleanup_results))
                isolate._setting_up = False
                return isolate
            except BaseException:
                isolate.kill()
                raise
        except (InterruptedInstallationError, PreparationCommandFailedError) as error:
            # Only throng wraps setup errors after _get has returned. An
            # earlier token callback can raise its own unrelated wrapper.
            if not allocation.allocated:
                raise
            if isinstance(error.__cause__, IsolateLostError):
                record_callback_loss(error.__cause__)
            if not isinstance(error.__cause__, InfrastructureError):
                raise
            failure = error.__cause__
        finally:
            self._allocation.reset(context)
        # Raising the cause inside the handler would link it back to the wrapper.
        try:
            raise failure from failure.__cause__
        finally:
            del failure

    def _credential(self) -> str:
        try:
            return self._credentials.get()
        except MissingTokenError:
            if not self.settings.ask_for_token:
                raise
            self.init()
            return self._credentials.get()

    def _get(self, state: bytes, token: AbstractToken = DefaultToken()) -> MutacompIsolate:  # noqa: B008
        check_allocation(token)
        settings = self.settings
        cap = settings.max_artifact_bytes
        if not isinstance(state, bytes) or (cap is not None and len(state) > cap):
            raise StateError('State must be bytes within the configured artifact limit.')
        api = API(settings, self._credential())
        channel = isolate_id = lease = None
        try:
            limit = self._preflight(api, token, len(state))
            allocation = self._allocation.get(_Allocation((None, None)))
            # Cancelled or rejected allocations never need the QUIC stack.
            from mutacomp.channel import Channel  # noqa: PLC0415

            channel = Channel(api)
            digest = hashlib.sha256(state).hexdigest()
            check_allocation(token)
            budget, timeout = allocation.budgets(settings)
            deadline = time.perf_counter() + budget
            key = uuid4().hex
            reply = self._reserve(api, key, deadline, {
                'transfer': {
                    'size': len(state), 'sha256': digest, 'client_candidates': channel.candidates,
                    'transfer_timeout': timeout, 'provisioning_timeout': budget,
                },
                'image': settings.image, 'os': 'linux', 'architecture': 'arm64', 'runtime': 'powercell-ubuntu-arm64-v1',
                'cpu_millis': round(settings.cpu * 1000), 'memory_bytes': int(settings.ram * 1024 ** 3),
                'disk_bytes': int(settings.disk * 1024 ** 3), 'retry_allowed': False,
            })
            try:
                isolate_id = identifier(reply.mapping().get('id'))
                lease = Lease(api, isolate_id, reply)
            except ProtocolError as error:
                raise UnconfirmedResponseError(str(error), reply.status_code, key) from error
            stream = Transfer(channel, lease, limit, timeout, settings.poll_interval, cap)
            try:
                computer_id = self._provision(api, stream, state, digest, token, deadline)
            except (InvalidTokenError, PermissionDeniedError, IsolateLostError):
                raise
            except ProtocolError as error:
                raise ChannelProtocolError(str(error)) from error
            except APIError as error:
                # The exchange can expire before the scheduler updates the isolate row.
                raise IsolateLostError('Could not confirm the allocated isolate.') from error
            allocation.allocated = True
            return MutacompIsolate(api, computer_id, stream)
        except BaseException as failure:
            with closing(api):
                try:
                    if lease is not None:
                        lease.stop()
                    if isolate_id is not None:
                        with suppress(APIError):
                            api.request('DELETE', 'isolates/' + isolate_id, body='skip')
                finally:
                    if channel is not None:
                        channel.close()
            if isinstance(failure, ServerUnavailableError):
                raise _AllocationUnavailableError(str(failure), failure.status_code, failure.idempotency_key) from failure
            raise

    @staticmethod
    def _artifact_limit(api: API) -> int:
        limit = api.request('GET', 'artifacts/limit').value()
        if type(limit) is not int or limit <= 0:
            raise ProtocolError('The API returned an invalid artifact limit.')
        return limit

    def _preflight(self, api: API, token: AbstractToken, size: int) -> int:
        try:
            api.check()
            check_allocation(token)
            limit = self._artifact_limit(api)
        except IsolateLostError:
            # A callback can lose its own channel during check_allocation.
            raise
        except ProtocolError as error:
            raise _PreflightProtocolError(str(error)) from error
        if size > limit:
            raise StateError(f'Initial state exceeds the server limit of {limit} bytes.')
        check_allocation(token)
        return limit

    @staticmethod
    def _reserve(api: API, key: str, deadline: float, payload: Dict[str, object]) -> Reply:
        try:
            return api.request('POST', 'isolates', key=key, payload=payload, deadline=deadline)
        except APIError as error:
            # The owner policy may have changed since the preflight.
            if error.status_code == 413:
                raise StateError('Initial state exceeds the current server limit.') from error
            raise

    @staticmethod
    def _provision(api: API, stream: Transfer, state: bytes, digest: str, token: AbstractToken, deadline: float) -> str:  # noqa: PLR0913
        lease = stream.lease
        path = 'isolates/' + lease.isolate_id

        def check() -> None:
            check_allocation(token)
            lease.check()

        while True:
            check()
            remaining(deadline)
            try:
                offer = api.request('GET', path + '/offer', deadline=deadline).mapping()
            except APIError as error:
                if error.status_code in (404, 409, 410):
                    lease.validate(api.request('GET', path, deadline=deadline).mapping())
                raise
            if offer:
                # The policy may have changed since preflight. Use the same
                # per-isolate snapshot as the agent and the HTTP relay.
                limit = offer.get('limit')
                if type(limit) is not int or limit <= 0 or limit < len(state):
                    raise ProtocolError('Invalid assigned artifact limit.')
                stream.limit = limit
                break
            time.sleep(min(api.settings.poll_interval, remaining(deadline)))
        check()
        stream.channel.check_wait = check
        stream.channel.connect(lease.isolate_id, offer, remaining(deadline))
        # Upload has a separate time budget. Waiting for capacity, negotiating
        # the channel and restoring state share the provisioning budget.
        upload_started = time.perf_counter()
        remaining(deadline)
        try:
            stream.upload(state, digest, token)
        except IsolateLostError as failure:
            if failure._callback_origin:
                raise  # The upload cannot resolve a lost callback command.
            # A failed create closes the relay even if the peer's final
            # diagnostic is still queued. Use only a confirmed failure.
            with suppress(APIError, ProtocolError):
                lease.validate(api.request('GET', path, attempts=1).mapping())
            raise
        stream.channel.check_wait = None
        deadline += time.perf_counter() - upload_started
        while True:
            check()
            remaining(deadline)
            payload = api.request('GET', path, deadline=deadline).mapping()
            if lease.validate(payload) == 'ready':
                remaining(deadline)
                check_allocation(token)
                return identifier(payload.get('computer_id'))
            time.sleep(min(api.settings.poll_interval, remaining(deadline)))

    def status(self) -> Status:
        connected, ready = False, False
        available: Optional[bool] = False
        valid: Optional[bool] = None
        source: Optional[str] = None
        error: Optional[str] = None
        with closing(API(self.settings, '')) as api:
            try:
                ready = api.request('GET', '', authenticated=False).mapping().get('status') == 'ready'
                connected = True
            except APIError as failure:
                connected = failure.status_code is not None
                error = str(failure)
            except ProtocolError as failure:
                connected = True
                error = str(failure)
        try:
            credential, source = self._credentials.peek()
            available = credential is not None
            if credential is not None:
                validate_token(credential)
                with closing(API(self.settings, credential)) as api:
                    try:
                        api.check()
                        valid, connected = True, True
                    except ServerUnavailableError as failure:
                        connected = connected or failure.status_code is not None
                        error = str(failure)
                    except (InvalidTokenError, PermissionDeniedError) as failure:
                        connected = True
                        valid = False
                        error = str(failure)
                    except (APIError, ProtocolError) as failure:
                        connected = True
                        error = str(failure)
        except InvalidTokenError as failure:
            valid = False
            error = str(failure)
        except KeyringError as failure:
            available = None
            source = 'keyring'
            error = str(failure)
        return Status(connected, ready, available, valid, source, error)
