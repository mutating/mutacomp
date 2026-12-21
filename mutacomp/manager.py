"""The throng manager defers credential checks until remote allocation."""

import hashlib
import time
from contextlib import closing
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Callable, List, Optional, Set, Type, TypeVar, Union, cast
from uuid import uuid4

from cantok import AbstractToken, DefaultToken
from throng import AbstractManager
from throng.abstracts.abstract_manager import ContextIsolateManager
from throng.abstracts.results import RunResultProtocol
from throng.errors import (
    InfrastructureError,
    InterruptedInstallationError,
    PreparationCommandFailedError,
)

from mutacomp.api import API, Reply, ServerClock, isolate_observation
from mutacomp.auth import Credentials, validate_token
from mutacomp.errors import (
    APIError,
    InvalidTokenError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    IsolateUnavailableError,
    KeyringError,
    MissingTokenError,
    MutacompError,
    OperationCancelledError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    StateError,
    _CommandUncertainty,
    _IsolateCleanup,
    _LeaseStateUnconfirmedError,
)
from mutacomp.isolate import (
    INFERRED_EXPIRY,
    PROVISIONAL_EXPIRY,
    MutacompIsolate,
    _CallbackCommands,
    _copy_exception_links,
    _find_scope_failure,
    _Lease,
    _request_unavailable,
    _ScopeReports,
)
from mutacomp.models import Status
from mutacomp.protocol import identifier
from mutacomp.settings import Settings
from mutacomp.state import read_state

_ExceptionPolicy = Union[bool, BaseException, Type[BaseException]]
_PolicyResult = TypeVar('_PolicyResult')
_UNCONFIRMED_SETUP_COMMAND = 'An accepted command from an allocation callback has an unconfirmed outcome.'


def _with_command_exception_policy(exception: _ExceptionPolicy, perform: Callable[[_ExceptionPolicy], _PolicyResult]) -> _PolicyResult:
    if isinstance(exception, (bool, BaseException)) and not isinstance(exception, IsolateLostError):
        return perform(exception)
    selected: Union[IsolateLostError, Type[BaseException]] = exception

    class CommandPolicyError(Exception):
        def __init__(self, message: str) -> None:
            try:
                original = selected if isinstance(selected, IsolateLostError) else selected(message)
            except IsolateLostError as loss:
                original = loss
            if not isinstance(original, IsolateLostError):
                raise original
            self.original = original
            super().__init__()
            _copy_exception_links(self, original, '__cause__', '__context__', '__suppress_context__')

    try:
        return perform(CommandPolicyError)
    except CommandPolicyError as error:
        original = error.original
    except BaseException as failure:
        context = failure.__context__
        if isinstance(context, CommandPolicyError):
            failure.__context__ = context.original
        raise
    raise original


def _preaccept_loss_after_cleanup(error: Optional[BaseException], cleanup: _IsolateCleanup) -> Optional[IsolateLostError]:
    return cleanup.loss if cleanup.can_retry(error) else None


def _guard_setup_loss(loss: IsolateLostError) -> None:
    commands = _CallbackCommands.current()
    if commands is not None and commands.unconfirmed:
        unavailable = IsolateUnavailableError(_UNCONFIRMED_SETUP_COMMAND)
        unavailable.results = loss.results
        raise unavailable from loss


def _refresh_initial_lease(api: API, isolate_id: str, failure: IsolateLeaseExpiredError, attempt: '_SetupAttempt', *, require_confirmation: bool) -> Reply:
    unresolved = _LeaseStateUnconfirmedError('The API could not confirm expiry of the current allocation lease.')
    unresolved.__cause__ = failure
    try:
        state = api.inspect_isolate_loss(isolate_id)
        attempt.was_ready |= state.status == 'ready'
        if state.expires_at is not None and not state.lease_live:
            require_confirmation |= state.expires_at != failure._lease_expires_at
            state = api.verify_expiry(isolate_id, state.expires_at)
            attempt.was_ready |= state.status == 'ready'
    except _LeaseStateUnconfirmedError as error:
        attempt.was_ready |= error.observed_ready
        raise
    except (InvalidTokenError, PermissionDeniedError):
        raise
    except (APIError, ProtocolError) as error:
        raise (unresolved if require_confirmation else failure) from error
    if state.loss is not None:
        raise state.loss from failure
    if state.has_failed:
        if attempt.was_ready:
            raise IsolateLostError('The API reports that the active isolate failed.') from failure
        raise IsolateUnavailableError('The remote isolate could not be provisioned.') from failure
    if state.lease_live or state.renewed:
        return state.reply
    if state.expiry is not None and state.expiry.confirmed_by_rejection:
        raise IsolateLeaseExpiredError('The API reports that the isolate lease expired.') from failure
    raise unresolved


def _cleanup_initial_lease(api: API, isolate_id: str, failure: MutacompError, earlier_clock: Optional[ServerClock], *, was_ready: bool) -> Optional[MutacompError]:
    try:
        reply, observation = api.delete_isolate(isolate_id, inspect=True)
        sent_at: Optional[float] = reply.first_possible_send_at
    except APIError as error:
        if not _request_unavailable(error):
            raise
        sent_at = error._possibly_sent_at
        observation = None
    if observation is None:
        observation = api.inspect_isolate_loss(isolate_id)
    loss = observation.loss_before_delete(sent_at, earlier_clock, was_ready=was_ready)
    if loss is not None:
        return loss
    if isinstance(failure, IsolateLeaseExpiredError):
        return observation.resolve_inferred_expiry(failure._lease_expires_at, was_ready=was_ready)
    return None


class _MutacompScope(ContextIsolateManager):
    _allocation_uncertainty: _CommandUncertainty

    def __enter__(self) -> MutacompIsolate:
        with _CallbackCommands() as commands:
            try:
                isolate = cast(MutacompIsolate, super().__enter__())
            except InfrastructureError as error:
                if commands.unconfirmed:
                    raise IsolateUnavailableError(_UNCONFIRMED_SETUP_COMMAND) from error
                raise
            self._allocation_uncertainty = commands.uncertainty
            isolate._scope_reports = _ScopeReports()
            return isolate

    def __exit__(self, exc_type: Optional[Type[BaseException]], exc_value: Optional[BaseException], traceback: Optional[TracebackType]) -> None:
        if self.isolate is None:
            return super().__exit__(exc_type, exc_value, traceback)
        isolate = cast(MutacompIsolate, self.isolate)
        if not isolate._owns_process():
            isolate.kill()
            return None
        work = isolate._callback_work
        scope = isolate._scope_reports
        selected = None
        try:
            selected = _find_scope_failure(exc_value, traceback, scope)
        finally:
            work.closing_failure = selected
            try:
                super().__exit__(exc_type, exc_value, traceback)
            finally:
                isolate._scope_reports = None
                work.closing_failure = None
        report = selected[1] if selected is not None else None
        loss = _preaccept_loss_after_cleanup(exc_value, isolate._lease.cleanup)
        failure = loss or exc_value
        if isinstance(failure, InfrastructureError) and self._allocation_uncertainty.has_unconfirmed():
            unavailable = IsolateUnavailableError(_UNCONFIRMED_SETUP_COMMAND)
            if report is not None:
                unavailable.results = report.results
            elif isinstance(failure, MutacompError) and isolate._lease.owns_error(failure):
                unavailable.results = failure.results
            raise unavailable from failure
        if isinstance(failure, InfrastructureError) and scope is not None and scope.blocks_retry():
            raise isolate._unconfirmed_command_error(
                failure, report.results if report is not None else (),
                message='Retrying the attempt could run a command twice.',
            ) from failure
        if loss is not None:
            raise loss from exc_value


@dataclass
class _SetupAttempt:
    lease: Optional[_Lease] = None
    was_ready: bool = False


class MutacompManager(AbstractManager):
    def __init__(self, path: Union[str, Path] = '.', exclude: Optional[List[str]] = None, prepare: Optional[List[str]] = None, packages: Optional[List[str]] = None, *, settings: Optional[Settings] = None) -> None:
        super().__init__(path, exclude, prepare, packages)
        self.settings = settings if settings is not None else Settings()
        self._credentials = Credentials(self.settings)
        self._setup_attempt: ContextVar[Optional[_SetupAttempt]] = ContextVar('mutacomp_setup_attempt', default=None)

    def init(self) -> None:
        self._credentials.init()

    def read(self) -> bytes:
        return read_state(self.path, self.exclude, self.settings.max_artifact_bytes)

    def get_python(self) -> str:
        return self.settings.python

    @property
    def scope(self) -> ContextIsolateManager:
        return _MutacompScope(self)

    def run(self, command: str, token: AbstractToken = DefaultToken(), exception: _ExceptionPolicy = False, infrastructure_retries: int = 3, state: Optional[bytes] = None) -> RunResultProtocol:  # noqa: B008
        run = super().run
        return _with_command_exception_policy(exception, lambda policy: run(command, token=token, exception=policy, infrastructure_retries=infrastructure_retries, state=state))

    def chain(self, *commands: str, token: AbstractToken = DefaultToken(), exception: _ExceptionPolicy = False, infrastructure_retries: int = 3, state: Optional[bytes] = None) -> List[RunResultProtocol]:  # noqa: B008
        chain = super().chain
        return _with_command_exception_policy(exception, lambda policy: chain(*commands, token=token, exception=policy, infrastructure_retries=infrastructure_retries, state=state))

    def get(self, state: bytes, token: AbstractToken = DefaultToken()) -> MutacompIsolate:  # noqa: B008
        attempt = _SetupAttempt()
        context = self._setup_attempt.set(attempt)
        try:
            isolate = cast(MutacompIsolate, super().get(state, token=token))
        except (InterruptedInstallationError, PreparationCommandFailedError) as error:
            cause = error.__cause__
            lease = attempt.lease
            if lease is None:
                raise
            if isinstance(cause, IsolateLostError) and lease.owns_error(cause):
                # Throng wraps errors from setup after cleaning up the isolate.
                _guard_setup_loss(cause)
                raise cause from None
            loss = _preaccept_loss_after_cleanup(cause, lease.cleanup)
            if loss is not None:
                _guard_setup_loss(loss)
                raise loss from cause
            raise
        finally:
            attempt.lease = None  # Copied contexts can outlive allocation.
            self._setup_attempt.reset(context)
        try:
            isolate._finish_setup()
        except BaseException as failure:
            try:
                isolate.kill()
            except Exception:  # noqa: BLE001 - preserve the setup failure after best-effort cleanup.
                pass
            lease = isolate._lease
            loss = _preaccept_loss_after_cleanup(failure, lease.cleanup)
            if loss is not None:
                _guard_setup_loss(loss)
                raise loss from failure
            if isinstance(failure, IsolateLostError) and lease.owns_error(failure):
                _guard_setup_loss(failure)
            raise
        return isolate

    def _get(self, state: bytes, token: AbstractToken = DefaultToken()) -> MutacompIsolate:  # noqa: B008, PLR0915
        if not token:
            raise OperationCancelledError('Isolate allocation was canceled.')
        if not isinstance(state, bytes) or len(state) > self.settings.max_artifact_bytes:
            raise StateError('State must be bytes within the configured artifact limit.')
        try:
            credential = self._credentials.get()
        except MissingTokenError:
            if not self.settings.ask_for_token:
                raise
            self.init()
            credential = self._credentials.get()
        api = API(self.settings, credential)
        isolate_id: Optional[str] = None
        artifact_id: Optional[str] = None
        lease: Optional[_Lease] = None
        attempt = self._setup_attempt.get() or _SetupAttempt()
        try:
            api.check()
            if not token:
                raise OperationCancelledError('Isolate allocation was canceled.')
            artifact = api.request('POST', 'artifacts', content=state, attempts=1).mapping()
            artifact_id = identifier(artifact.get('id'))
            if artifact.get('sha256') != hashlib.sha256(state).hexdigest():
                raise ProtocolError('Uploaded state checksum does not match.')
            if not token:
                raise OperationCancelledError('Isolate allocation was canceled.')
            settings = self.settings
            reply = api.request('POST', 'isolates', key=uuid4().hex, payload={
                'state_artifact_id': artifact_id, 'image': settings.image,
                'os': 'linux', 'architecture': 'arm64', 'runtime': 'powercell-ubuntu-arm64-v1',
                'cpu_millis': round(settings.cpu * 1000), 'memory_bytes': int(settings.ram * 1024 ** 3),
                'disk_bytes': int(settings.disk * 1024 ** 3), 'retry_allowed': False,
            })
            payload = reply.mapping()
            isolate_id = identifier(payload.get('id'))
            deadline = time.perf_counter() + settings.operation_timeout
            checked_expirations: Set[Optional[datetime]] = set()
            while True:
                if not token:
                    raise OperationCancelledError('Isolate allocation was canceled.')
                if identifier(payload.get('id')) != isolate_id:
                    raise ProtocolError('Provisioning returned a different isolate.')
                observation = isolate_observation(reply, payload)
                if lease is not None:
                    observation = lease.observe_state(observation)
                    lease.check(refresh_loss=True)
                if observation.loss is not None:
                    raise observation.loss
                status = observation.status
                attempt.was_ready |= status == 'ready'
                if status not in ('ready', 'provisioning'):
                    raise IsolateUnavailableError('The remote isolate could not be provisioned.')
                if observation.reply is not reply:
                    reply = observation.reply
                    payload = reply.mapping()
                computer_id = identifier(payload.get('computer_id')) if status == 'ready' else None
                if lease is None:
                    try:
                        worker = _Lease(api, isolate_id, reply, payload)
                    except IsolateLeaseExpiredError as error:
                        if observation.expires_at in checked_expirations or (checked_expirations and time.perf_counter() >= deadline):
                            raise _LeaseStateUnconfirmedError('The refreshed allocation no longer has a usable lease.') from error
                        reply = _refresh_initial_lease(api, isolate_id, error, attempt, require_confirmation=bool(checked_expirations))
                        checked_expirations.add(observation.expires_at)
                        payload = reply.mapping()
                        continue
                    worker.start()
                    lease = worker
                    lease.check(refresh_loss=True)
                if computer_id is None:
                    ready = lease.ready_reply
                    if ready is not None:
                        lease.check(refresh_loss=True)
                        computer_id = identifier(ready.mapping().get('computer_id'))
                if computer_id is not None:
                    if not token:
                        raise OperationCancelledError('Isolate allocation was canceled.')
                    attempt.lease = lease
                    return MutacompIsolate(api, isolate_id, computer_id, lease)
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    raise OperationTimeoutError('Timed out waiting for a remote isolate.')
                time.sleep(min(float(settings.poll_interval), remaining))
                reply = lease.poll_provisioning()
                payload = reply.mapping()
        except BaseException as failure:
            resolution = None
            try:
                if lease is not None and isinstance(failure, IsolateLeaseExpiredError) and lease.owns_error(failure):
                    resolution = lease.finish_expiry_check(failure)
                elif lease is not None:
                    diagnosis: Optional[MutacompError]
                    if isinstance(failure, _LeaseStateUnconfirmedError):
                        lease.fail(failure)
                        diagnosis = failure
                    else:
                        diagnosis = lease.lifecycle_diagnosis(failure)
                    try:
                        lease.delete()
                    except APIError as cleanup_error:
                        if not _request_unavailable(cleanup_error):
                            raise
                    if diagnosis is not None:
                        resolution = lease.reconcile_loss(diagnosis, for_cleanup=True)
                elif isolate_id is not None:
                    if isinstance(failure, _LeaseStateUnconfirmedError) or (isinstance(failure, IsolateLeaseExpiredError) and failure._evidence in PROVISIONAL_EXPIRY):
                        resolution = _cleanup_initial_lease(api, isolate_id, failure, reply.server_clock(), was_ready=attempt.was_ready)
                    else:
                        api.request('DELETE', 'isolates/' + isolate_id, body='skip')
                elif artifact_id is not None:
                    api.request('DELETE', 'artifacts/' + artifact_id, body='skip')
            except (InvalidTokenError, PermissionDeniedError) as denial:
                if isinstance(failure, IsolateLeaseExpiredError) and failure._evidence in INFERRED_EXPIRY:
                    resolution = denial
            except Exception:  # noqa: BLE001
                pass
            finally:
                api.close()
            if resolution is not None and resolution is not failure:
                raise resolution from failure
            raise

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
