"""One serial command stream per isolate, with an independently renewed lease."""

import os
import shlex
import threading
import time
from concurrent.futures import wait
from contextlib import contextmanager, suppress
from functools import partial
from itertools import count
from types import (
    FunctionType,
    GetSetDescriptorType,
    MemberDescriptorType,
    TracebackType,
)
from typing import (
    Callable,
    Dict,
    Iterator,
    List,
    Mapping,
    NamedTuple,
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
from weakref import ref

from cantok import AbstractToken, DefaultToken, SimpleToken
from exceptiongroup import BaseExceptionGroup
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
)

from mutacomp.api import API
from mutacomp.callbacks import (
    TokenPoll,
    _Loss,
    callback_call,
    record_callback_loss,
    token_allows,
)
from mutacomp.errors import (
    APIError,
    CancellationTimeoutError,
    ChannelProtocolError,
    InvalidTokenError,
    IsolateChainInterruptedError,
    IsolateClosedError,
    IsolateLostError,
    IsolateUnavailableError,
    MetadataError,
    MutacompError,
    OperationTimeoutError,
    PermissionDeniedError,
    ProtocolError,
)
from mutacomp.models import MutacompResult
from mutacomp.protocol import (
    identifier,
    number,
    object_value,
    optional_text,
    text,
    when,
)
from mutacomp.settings import _env
from mutacomp.transfer import (
    Transfer,
    message,
    response,
)

_MAX_TEXT_CHARS = 1_048_576

# Ubuntu marks its Python as externally managed (PEP 668). Packages land in the user site.
_PIP_INSTALL = 'python3 -m pip install --break-system-packages -- '


ExceptionPolicy = Union[bool, BaseException, Type[BaseException]]


_Result = TypeVar('_Result')


def with_command_policy(
    exception: ExceptionPolicy,
    invoke: Callable[[ExceptionPolicy], _Result],
    isolate: Optional['MutacompIsolate'] = None,
) -> _Result:
    """Keep caller-provided plugin errors outside chain and transport handling.

    Release references to the raised error on exit, including the policy
    argument in run and chain. Its traceback can otherwise keep the isolate
    and its lease alive until cyclic collection.
    """
    if isinstance(exception, bool):
        return invoke(exception)
    selected: Union[BaseException, Type[BaseException]] = exception

    class CommandPolicyError(Exception):
        def __init__(self, message: str) -> None:
            try:
                if isinstance(selected, BaseException):
                    original = selected
                elif isolate is None:
                    # The manager unwraps the policy after cleanup. The isolate
                    # already tracks this whole constructor as one callback.
                    original = selected(message)
                else:
                    original = callback_call(lambda: selected(message), isolate._managed_loss)
            except MutacompError as failure:
                # Propagate failures of the constructor's own operations.
                # A supplied exception instance never takes this path.
                if isinstance(failure, (InvalidTokenError, PermissionDeniedError)) or failure._receipt_origin is not None:
                    raise
                if isinstance(failure, IsolateLostError) and failure._callback_origin:
                    raise
                original = failure
            try:
                if not isinstance(original, MutacompError):
                    raise original
                self.original = original
            finally:
                # A failing constructor can include this frame in its traceback.
                del original, self

    try:
        return invoke(CommandPolicyError)
    except CommandPolicyError as failure:
        original = failure.original
        if isolate is not None and isolate._series.current is not None:
            # A user can supply an exception that still carries an earlier loss.
            isolate._series.current.exit_policy = True
    except (APIError, IsolateLostError) as error:
        # An unresolved step can take precedence over the retry's exit
        # policy or over a DELETE error that already wraps that policy.
        cause = error.__cause__
        if isinstance(cause, CommandPolicyError):
            error.__cause__ = cause.original
        for failure_link in (error, cause):
            if isinstance(failure_link, (APIError, IsolateLostError)) and isinstance(failure_link.__context__, CommandPolicyError):
                failure_link.__context__ = failure_link.__context__.original
        # A callback traceback can reach this frame and the previous attempt.
        del cause, failure_link
        raise
    finally:
        # The local exception class can outlive a call until cyclic GC.
        del isolate, selected, exception
    try:
        raise original
    finally:
        del original


class _Report(NamedTuple):
    key: int
    results: Tuple[RunResultProtocol, ...]
    exit_policy: bool


class _Receipts(List[RunResultProtocol]):
    """Identify a call without holding its entire output through a nested exception."""

    _keys = count(1)

    def __init__(self, parent: Optional['_Receipts']) -> None:
        super().__init__()
        self.key = next(self._keys)
        self.checking = False
        self.exit_policy = False
        self.children: List[Tuple[int, int]] = []
        # A DELETE inside a callback includes successful nested commands
        # on this isolate, independently of other threads using the stream.
        self.confirmed: List[RunResultProtocol] = [] if parent is None else parent.confirmed
        self.start = len(self.confirmed)

    def report(self, failure: Optional[_Report]) -> _Report:
        if failure is None:
            return _Report(self.key, tuple(self), self.exit_policy)
        # A callback can run diagnostics after catching a worker failure.
        # Retain only steps before that call and its own failed sequence.
        end = next((start for key, start in self.children if key >= failure.key), len(self))
        return _Report(self.key, (*self[:end], *failure.results), failure.exit_policy)


class _Attempt:
    """Track the current submission and callback loss within one attempt."""

    def __init__(self, pending: Dict[Optional[int], IsolateLostError]) -> None:
        self.loss = _Loss()
        self.pending = pending
        self.step: Optional[int] = None

    def remember_loss(self, failure: IsolateLostError, token: AbstractToken) -> None:
        # Setup losses clear together. With the default token, reaching the
        # first lost step also resends every earlier step. A cancellable
        # token can skip those individually.
        if self.pending and (self.step is None or type(token) is DefaultToken):
            return
        if self.step is not None or failure._during_setup:
            self.pending[self.step] = failure


class _Invocation(threading.local):
    # ContextVars can propagate to an independent worker on Python 3.14.
    current: Optional[_Receipts] = None
    # A worker may close the isolate and replace its cleanup list even
    # before the manager's next exchange can acquire the stream.
    managed: Optional[List[RunResultProtocol]] = None
    step: Optional[int] = None


class _Detached(NamedTuple):
    error: Callable[[], Optional[BaseException]]
    report: _Report


def _merge_results(steps: Sequence[RunResultProtocol], nested: Tuple[RunResultProtocol, ...]) -> Tuple[RunResultProtocol, ...]:
    # Synchronous callbacks can already share receipts with their caller.
    known = {id(result) for result in steps}
    return (*steps, *(row for row in nested if id(row) not in known))


def _token_check_loss(failure: Exception) -> IsolateLostError:
    # Build outside the raising frame so its traceback cannot retain the chain after a retry.
    error = IsolateLostError('The cancellation check failed while waiting for the command result.')
    if isinstance(failure, IsolateLostError):
        error._callback_origin = failure._callback_origin
    return error


def _propagate(error: BaseException) -> NoReturn:
    # Keep the report in frame globals without retaining the exception in its own traceback.
    try:
        raise error
    finally:
        del error


class _CommandPoll(TokenPoll):
    """Own the stream until ACK, then let queued calls finish before joining the token worker."""

    def __init__(self, isolate: 'MutacompIsolate', token: AbstractToken) -> None:
        super().__init__(token, isolate._managed_loss)
        self._isolate = isolate
        self._acquired = False
        self.receipts: Optional[List[RunResultProtocol]] = None

    def __enter__(self) -> '_CommandPoll':
        return self

    def acquire(self) -> bool:
        # A callback may read the isolate. Check it outside the lock and
        # repeat after waiting for an intervening snapshot's ACK.
        isolate = self._isolate
        isolate._check_stream()
        while isolate._can_submit(self.token):
            # An interrupt can land on either side of acquire(). RLock
            # rejects release when this thread does not own the stream.
            self._acquired = True
            self._acquired = isolate._stream.acquire(blocking=False)
            if self._acquired:
                # Keep this list through ACK even if DELETE detaches it.
                self.receipts = isolate._cleanup_results
                return True
            with isolate._queued_stream():
                isolate._check_alive()
        return False

    def __exit__(self, _kind: object, error: Optional[BaseException], _trace: object) -> None:
        try:
            if self._acquired:
                with suppress(RuntimeError):
                    self._isolate._stream.release()
        finally:
            self.receipts = None  # Output finalizers may need the stream.
            self.close()
        if self.pending is None:
            return
        if error is None:
            self._isolate._can_submit(self.token, self)
            return

        # An interrupted worker must stop retries. A lost callback is
        # also not replayable, even if the main command lost its reply.
        loss = self.pending.exception()
        self.pending = None
        if not isinstance(error, Exception) or loss is None:
            return
        # A queued observer of the same failure sent no command of its
        # own. It cannot replace a refusal or veto retry of the lost step.
        if isinstance(error, (InvalidTokenError, PermissionDeniedError, IsolateLostError)) and isinstance(loss, IsolateLostError):
            if loss._already_lost and loss._loss_owner is self._isolate._identity:
                return
        if isinstance(loss, IsolateLostError) and isinstance(error, IsolateLostError):
            error._callback_origin = loss._callback_origin
            error.__cause__ = loss
        elif isinstance(loss, IsolateLostError) or not isinstance(loss, Exception):
            try:
                raise loss
            finally:
                del loss


class MutacompIsolate(AbstractIsolate):
    def __init__(self, api: API, computer_id: str, transfer: Transfer) -> None:
        self._api = api
        self._id = transfer.lease.isolate_id
        self._computer_id = computer_id
        self._transfer = transfer
        # Throng can block in pip or prepare before get() returns.
        transfer.lease.on_failure = partial(transfer.channel.close, wait=False)
        self._pid = os.getpid()
        self._closed = False
        self._explicit_close = False
        self._stream = threading.RLock()
        self._closing = threading.Lock()
        self._receipt_lock = threading.Lock()
        self._active = False
        self._checking_token = False
        self._waiters: Set[object] = set()
        self._lost = False
        self._setting_up = True
        self._setup_pending = False
        self._attempt: Optional[_Attempt] = None
        self._prepared: List[Tuple[RunResultProtocol, ...]] = []
        self._cleanup_results: List[RunResultProtocol] = []
        self._identity = object()  # Exceptions must remain serializable across processes.
        self._series = _Invocation()
        self._scoped = False
        self._detached: Dict[int, _Detached] = {}

    def __del__(self) -> None:
        with suppress(Exception):
            self.kill()

    @property
    def _managed_loss(self) -> Optional[_Loss]:
        # A token or an exception constructor may join a worker using this
        # isolate. Both threads must agree on the first command that was lost.
        attempt = self._attempt
        return attempt.loss if attempt is not None and self._managed else None

    @property
    def _managed(self) -> bool:
        return self._series.managed is not None

    def _owns_loss(self, error: IsolateLostError) -> bool:
        # One token can lose two isolates. Only the first one to report
        # this loss can extend it with its earlier receipts.
        return self._lost and (error._loss_owner is None or error._loss_owner is self._identity)

    def _operation(self, invoke: Callable[[], _Result]) -> _Result:
        # A single pop claims the setup results even on free-threaded Python.
        try:
            prepared = self._prepared.pop()
        except IndexError:
            prepared = ()
        attempt = self._attempt if self._series.step is None else None
        try:
            # A token can call this same isolate on the manager's thread.
            # Only the outer operation owns a step in the retry sequence.
            if self._setting_up or self._series.step is not None:
                return invoke()
            return self._invoke(invoke, prepared)
        except IsolateLostError as error:
            if self._owns_loss(error):
                # _steps has already gathered all confirmed work, including setup.
                error._loss_owner = self._identity
                error._during_setup = self._setup_pending
                if attempt is not None or self._attempt is None:
                    record_callback_loss(error)
            else:
                # A worker can lose another isolate in a nested callback.
                # An old loss reused as an exit policy is not a new failure.
                report = self._direct_report(error) if attempt is not None and error._callback_origin else None
                if report is None or report.exit_policy:
                    raise
            if attempt is not None:
                attempt.loss.record(error)
            raise

    def _cleanup_key(self) -> int:
        # A queued call must not keep its predecessor's output alive.
        results = self._cleanup_results
        return results.key if isinstance(results, _Receipts) else 0

    def _publish(self, rows: List[RunResultProtocol], expected: Optional[int] = None) -> None:
        if self._pid != os.getpid():
            return  # A vanished parent thread could hold the lock after fork.
        # A concurrent command can finish while an empty call is returning.
        previous = None
        try:
            with self._receipt_lock:
                previous = self._cleanup_results
                if expected is None or self._cleanup_key() == expected:
                    self._cleanup_results = rows
        finally:
            del previous  # Finalize outside the lock, even on interruption.

    def _invoke(self, invoke: Callable[[], _Result], prepared: Tuple[RunResultProtocol, ...]) -> _Result:
        previous = self._cleanup_key()
        parent = self._series.current
        results = _Receipts(parent)
        # Setup belongs to the first manual call both on interruption
        # (confirmed) and on a failed DELETE after scope exit (results).
        results.extend(prepared)
        results.confirmed.extend(prepared)
        self._series.current = results
        try:
            return invoke()
        except BaseException as error:
            # Loss reports already carry their receipts. The dead channel
            # cannot have another cleanup failure at scope exit.
            if isinstance(error, IsolateLostError) and self._owns_loss(error):
                raise
            if self._scoped:
                report = results.report(self._failure_report(error, results.key))
            elif isinstance(error, MutacompError):
                # A raw get has no scope cleanup. Only retain what the worker
                # already reported, never the output of an unrelated exit policy.
                report = _Report(results.key, () if results.exit_policy else error.results, results.exit_policy)
            else:
                raise
            if self._scoped:
                detached, key = self._detached, id(error)
                with suppress(TypeError):
                    def forget(_reference: object) -> None:
                        detached.pop(key, None)

                    reference = ref(error, forget)
                    detached[key] = _Detached(reference, report)
            # Built-in exceptions may not support weak references. Frame
            # globals survive clear_frames() without editing the exception.
            namespace = dict(__name__=__name__, owner=self._series, report=report)
            propagate = cast(Callable[[BaseException], NoReturn], FunctionType(_propagate.__code__, namespace))
            propagate(error)
        finally:
            self._series.current = parent
            if parent is None:
                # DELETE may keep a nested diagnostic. Its shared list of
                # acknowledgements is needed only while the outer call runs.
                results.confirmed.clear()
            if parent is not None and parent.checking:
                parent.children.append((results.key, len(parent)))
                parent.extend(results)
                self._publish(parent, results.key)
            elif self._attempt is None and not results:
                self._publish([], previous)
            # A late ACK or exit policy can publish results after DELETE.
            if self._closed:
                self._cleanup_results = []
                self._detached.clear()

    def _direct_report(self, error: BaseException) -> Optional[_Report]:
        # A worker's error can outlive DELETE. Its traceback still carries
        # the matching report after disposal clears the detached receipts.
        fields: Mapping[str, GetSetDescriptorType] = vars(BaseException)
        trace: Optional[TracebackType] = fields['__traceback__'].__get__(error)
        while trace:
            frame = trace.tb_frame
            if frame.f_code is _propagate.__code__:
                namespace: Dict[str, object] = frame.f_globals
                if namespace.get('owner') is self._series:
                    return cast(_Report, namespace['report'])
            trace = trace.tb_next
        detached = self._detached.get(id(error))
        return detached.report if detached and detached.error() is error else None

    def _failure_report(self, error: Optional[BaseException], since: int = 0) -> Optional[_Report]:
        """Find the failed operation even after a diagnostic call on this isolate."""
        seen = set()
        fields: Mapping[str, GetSetDescriptorType] = vars(BaseException)
        pending = [error]
        while pending:
            error = pending.pop()
            if error is None or id(error) in seen:
                continue
            seen.add(id(error))
            report = self._direct_report(error)
            if report is not None and report.key > since:
                return report
            cause: Optional[BaseException] = fields['__cause__'].__get__(error)
            if cause is None and not cast(bool, fields['__suppress_context__'].__get__(error)):
                cause = fields['__context__'].__get__(error)
            pending.append(cause)
            if issubclass(type(error), BaseExceptionGroup):
                group: Mapping[str, Union[MemberDescriptorType, property]] = vars(BaseExceptionGroup)
                members: Tuple[BaseException, ...] = group['exceptions'].__get__(error)
                pending.extend(reversed(members))
        return None

    def _check_alive(self) -> float:
        if os.getpid() != self._pid:
            with suppress(Exception):
                self._api.close()
            raise IsolateClosedError('The isolate belongs to another process.')
        if self._explicit_close:
            raise IsolateClosedError('The isolate is closed.')
        if self._lost:
            # Preserve a refusal between steps, including manual calls with
            # a prefix. A new call on a lost isolate has no such receipts.
            if self._managed or self._series.current:
                self._transfer.lease.check_denial(self._current_results())
            error = IsolateLostError('The previous operation lost its agent channel.')
            error._already_lost = True
            error._loss_owner = self._identity
            # A diagnostic call may be inside the original command's handler.
            try:
                raise error
            finally:
                del error
        try:
            return self._transfer.lease.check()
        except MutacompError as failure:
            if self._setting_up or isinstance(failure, (InvalidTokenError, PermissionDeniedError)):
                failure.results = self._current_results()
            # Renewal can fail between operations, before _exchange starts.
            self._lost = True
            self.kill()
            raise

    @contextmanager
    def _exchange(self, *, snapshot: bool = False) -> Iterator[None]:
        # A callback may re-enter this client. A second exchange would consume
        # the reply for an outstanding command, even on the same thread.
        self._check_alive()
        if self._active:
            raise IsolateUnavailableError('An operation is already using this isolate.')
        self._active = True
        complete = False
        try:
            yield
            complete = True
        except IsolateClosedError as failure:
            raise IsolateLostError('The isolate closed during an exchange.') from failure
        except (InvalidTokenError, PermissionDeniedError) as failure:
            if not failure.results:
                failure.results = self._current_results()
            raise
        except IsolateLostError as failure:
            # A renewal refusal can interrupt any I/O. Another observer
            # may already have disposed of the channel before we wake.
            if not self._explicit_close and failure._callback_origin is None:
                self._transfer.lease.check_denial(self._current_results())
            raise
        except IsolateUnavailableError as failure:
            # A rejected snapshot is complete. During run this error can come
            # from a token callback while the reply is still in flight.
            complete = snapshot
            if snapshot:
                self._attach_progress(failure, self._current_results())
            raise
        except ProtocolError as failure:
            raise ChannelProtocolError('Invalid agent message.') from failure
        except (APIError, OSError) as failure:
            raise IsolateLostError('The agent connection was lost.') from failure
        finally:
            self._active = False
            self._checking_token = False
            # An exception (including a user callback or interrupt) may leave
            # an unread reply. Do not renew a broken channel in an open scope.
            if not complete:
                # A concurrent explicit kill leaves this operation uncertain
                # even though subsequent calls must see a closed isolate.
                self._lost = True
                if not self._closed:
                    self.kill()

    def get_id(self) -> str:
        return 'mutacomp:' + self._api.base_url + ':' + self._id

    def get_resources_description(self) -> IsolateResourcesDescription:
        return IsolateResourcesDescription(shared=True, shared_with=None, internet=True)

    def _attach_progress(self, error: MutacompError, results: Tuple[RunResultProtocol, ...]) -> None:
        # A snapshot refusal or failed token check can be re-raised after
        # further commands. Only the originating call may extend the report.
        error._receipt_origin = (self._identity, next(_Receipts._keys))
        error.results = results

    def _current_results(self) -> Tuple[RunResultProtocol, ...]:
        current = self._series.current
        if current is not None:
            return tuple(current.confirmed[current.start:])
        return tuple(self._cleanup_results if self._setting_up else self._series.managed or ())

    def kill(self) -> None:
        if os.getpid() != self._pid:
            self._api.close()  # Drop the child's pools, without sending DELETE.
            return
        disposing = False
        current = results = None
        try:
            with self._closing:
                if self._closed:
                    return
                # Later rejected calls cannot change the receipts of this DELETE.
                current = self._series.current
                results = tuple(self._cleanup_results if current is None or self._managed else current.confirmed)
                try:
                    self._explicit_close = not self._lost
                    self._closed = True
                    self._transfer.lease.stop()
                    # Mark destruction before the agent observes a lost peer.
                    self._api.request('DELETE', 'isolates/' + self._id, body='skip')
                except APIError as error:
                    # During setup throng calls kill while handling the original
                    # command failure. Preserve that failure and its result.
                    if self._explicit_close and not self._setting_up:
                        error.results = results
                        raise
                finally:
                    # Until the transition to closed, a later kill must
                    # still be able to use both transports for shutdown.
                    if self._closed:
                        disposing = True
                        try:
                            self._transfer.channel.close()
                        finally:
                            self._api.close()
        finally:
            # A result finalizer may call kill, even from another thread.
            # Only the call that took ownership of shutdown drops the reports.
            if disposing:
                self._cleanup_results = []
                self._prepared = []
                self._detached.clear()
            del results, current

    def _can_submit(self, token: AbstractToken, poll: Optional[TokenPoll] = None) -> bool:
        try:
            current = self._series.current
            if current is not None:
                current.checking = True
            try:
                if poll is not None:
                    allowed = callback_call(poll.result, self._managed_loss)
                else:
                    allowed = token_allows(token, self._managed_loss)
            finally:
                if current is not None:
                    current.checking = False
            return allowed
        except InfrastructureError as failure:
            # An interrupted manual chain already identifies the lost work.
            # A manager must not retry its own commands for a foreign loss.
            if isinstance(failure, IsolateLostError) and (self._lost or failure._callback_origin):
                raise
            # Before send, a callback can fail independently of this isolate.
            # Replaying a confirmed prefix cannot fix that failure.
            completed = self._current_results()
            if not completed:
                raise
            error = MutacompError('The cancellation check interrupted the command sequence.')
            self._attach_progress(error, completed)
            try:
                raise error from failure
            finally:
                del error

    def _check_stream(self) -> None:
        if self._checking_token:
            raise IsolateUnavailableError('A pending command is checking its cancellation token.')

    @contextmanager
    def _queued_stream(self) -> Iterator[None]:
        # Register before checking so the command owner cannot miss a waiter
        # between the check and the blocking lock acquisition.
        waiter = object()
        try:
            self._waiters.add(waiter)
            self._check_stream()
            with self._stream:
                yield
        finally:
            self._waiters.discard(waiter)

    def _take_step(self) -> Optional[int]:
        # Consume the position before invoking any cancellation callback. Nested
        # commands, including those on the same thread, cannot confirm this step.
        step = self._series.step
        if step is not None:
            self._series.step = None
        return step

    def _validate_command(self, command: str) -> None:
        if not isinstance(command, str) or not command.strip() or len(command) > 65536 or '\0' in command:
            raise ValueError('Command must be nonempty text of at most 65536 characters without NUL.')
        command.encode('utf-8')
        self._environment()

    def _environment(self) -> Dict[str, str]:
        # In-place edits bypass Settings, including edits by the token
        # callback between the initial validation and the actual send.
        env = self._api.settings.env.copy()
        if not _env(env):
            for value in (*env.keys(), *env.values()):
                if isinstance(value, str):
                    value.encode('utf-8')  # Preserve UnicodeEncodeError for undecodable paths.
            raise ValueError('Invalid command environment.')
        return env

    def run(self, command: str, token: AbstractToken = DefaultToken(), exception: ExceptionPolicy = False) -> RunResultProtocol:  # noqa: B008
        run = super().run

        def invoke(policy: ExceptionPolicy) -> RunResultProtocol:
            # A single command can have an acknowledged prefix from its token.
            return self._steps(lambda: run(command, token=token, exception=policy))

        try:
            return self._operation(lambda: with_command_policy(exception, invoke, self))
        finally:
            del exception

    def _run(self, command: str, token: AbstractToken = DefaultToken()) -> MutacompResult:  # noqa: B008
        step = self._take_step()
        self._check_alive()
        self._validate_command(command)
        with _CommandPoll(self, token) as poll:
            if not poll.acquire():
                skipped = MutacompResult(success=False, killed_by_token=True)
                self._remember(skipped)
                return skipped
            return self._dispatch(command, poll, step)

    def _dispatch(self, command: str, poll: _CommandPoll, step: Optional[int]) -> MutacompResult:
        settings = self._api.settings
        command_id = str(uuid4())
        request = message(
            op='run', id=command_id, command=command, shell=settings.shell, cwd=settings.cwd,
            env=self._environment(), timeout_seconds=settings.command_timeout,
        )
        attempt = self._attempt if step is not None else None

        def submit() -> None:
            # A retry can skip cancelled steps. Release only the one being sent.
            if attempt is not None:
                attempt.pending.pop(step, None)
                attempt.step = step
            elif self._setting_up:
                self._setup_pending = True

        with self._exchange():
            self._transfer.send(request, time.perf_counter() + self._transfer.timeout, on_submit=submit)
            del request  # The encoded environment is no longer needed during the command.
            result = self._wait_for_result(command_id, poll)
            try:
                self._ack(command_id)
                if attempt is not None:
                    attempt.step = None
                self._setup_pending = False
                self._remember(result, poll=poll)
                return result
            finally:
                del result

    def _remember(self, result: RunResultProtocol, *, poll: Optional[_CommandPoll] = None) -> None:
        # A manual call replaces the previous operation even when cancelled
        # locally. Managed cleanup keeps only acknowledged agent replies.
        current = self._series.current
        if poll is not None and poll.receipts is not None and (self._setting_up or self._managed):
            poll.receipts.append(result)
        if current is not None and (poll is not None or self._attempt is None):
            current.confirmed.append(result)
            current.append(result)
            if self._attempt is None:
                self._publish(current)

    def _wait_for_result(self, command_id: str, poll: TokenPoll) -> MutacompResult:
        settings = self._api.settings
        deadline = time.perf_counter() + settings.command_timeout + settings.request_timeout
        cancelling = False
        by_token = False
        while True:
            self._check_alive()
            if not cancelling and type(poll.token) is not DefaultToken:
                # Keep existing waiters queued until ACK. New exchanges from
                # a callback must fail promptly, even on a different thread.
                self._checking_token = True
                try:
                    by_token = not poll.allowed(bool(self._waiters))
                except Exception as failure:
                    # The pending command lost its reply independently of any
                    # other isolate the callback was waiting on.
                    raise _token_check_loss(failure) from failure
                finally:
                    self._checking_token = poll.pending is not None and not poll.pending.done()
            lease_remaining = self._check_alive()
            now = time.perf_counter()
            if cancelling:
                if now >= deadline:
                    raise CancellationTimeoutError('The agent did not confirm cancellation in time.')
            elif by_token or now >= deadline:
                cancelling = True
                deadline = now + settings.cancellation_timeout
                try:
                    self._transfer.send(message(op='cancel', id=command_id), deadline)
                    continue
                except OperationTimeoutError as error:
                    raise CancellationTimeoutError('The cancellation request timed out.') from error
            frame = self._transfer.channel.receive(min(settings.poll_interval, deadline - now, lease_remaining))
            if frame is not None:
                if cancelling and time.perf_counter() >= deadline:
                    raise CancellationTimeoutError('The agent did not confirm cancellation in time.')
                result = response(frame, 'result', command_id)
                return self._result(command_id, result, by_token)

    def _output(self, raw: object, deadline: float) -> Tuple[str, Optional[bytes]]:
        info = object_value(raw)
        binary = info.get('binary')
        if type(binary) is not bool:
            raise ChannelProtocolError('Missing output format.')
        data = self._transfer.download(info, deadline)
        # Even four bytes per Unicode character cannot fit this output in text mode.
        if binary and len(data) > 4 * _MAX_TEXT_CHARS:
            return data.decode('utf-8', 'replace'), data
        try:
            value = data.decode('utf-8')
        except UnicodeDecodeError:
            if binary:
                return data.decode('utf-8', 'replace'), data
        else:
            if binary == ('\0' in value or len(value) > _MAX_TEXT_CHARS):
                return value, data if binary else None
            del value, data
            raise ChannelProtocolError('Output format does not match its contents.')
        # A chained UnicodeDecodeError would retain the entire rejected stream.
        del data
        raise ChannelProtocolError('Invalid text output.')

    def _result(self, command_id: str, payload: Dict[str, object], by_token: bool) -> MutacompResult:
        status = text(payload.get('status'))
        code = payload.get('returncode')
        if status not in ('completed', 'failed', 'cancelled', 'timed_out'):
            raise ChannelProtocolError('Invalid command status.')
        if type(code) is not int and (code is not None or status == 'completed'):
            raise ChannelProtocolError('Invalid command return code.')
        error = optional_text(payload.get('error'))
        deadline = time.perf_counter() + self._transfer.timeout
        stdout, stdout_bytes = self._output(payload.get('stdout'), deadline)
        try:
            stderr, stderr_bytes = self._output(payload.get('stderr'), deadline)
        except BaseException:
            del stdout, stdout_bytes
            raise
        if status == 'failed' and code is None and not stdout and not stderr:
            # No process was launched. An empty stream of a real process is ''.
            reason = 'Command launch failed' if error is None else error
            return MutacompResult(success=False, id=command_id, status=status, error=reason)
        return MutacompResult(
            success=status == 'completed' and code == 0, returncode=code, stdout=stdout, stderr=stderr,
            id=command_id, status=status, error=error, killed_by_token=by_token and status == 'cancelled',
            stdout_bytes=stdout_bytes, stderr_bytes=stderr_bytes,
        )

    def _ack(self, operation_id: str) -> None:
        self._transfer.send(message(op='ack', id=operation_id), time.perf_counter() + self._transfer.timeout)

    def read(self) -> bytes:
        self._check_alive()
        with self._queued_stream(), self._exchange(snapshot=True):
            operation_id = str(uuid4())
            deadline = time.perf_counter() + self._api.settings.operation_timeout
            self._transfer.send(message(op='snapshot', id=operation_id), deadline)
            header = response(self._transfer.receive(deadline), 'snapshot', operation_id)
            data = self._transfer.download(header, time.perf_counter() + self._transfer.timeout)
            try:
                self._ack(operation_id)
                return data
            finally:
                del data

    def chain(self, *commands: str, token: AbstractToken = DefaultToken(), exception: ExceptionPolicy = False) -> List[RunResultProtocol]:  # noqa: B008
        def invoke(policy: ExceptionPolicy) -> List[RunResultProtocol]:
            return self._steps(lambda: self._chain(commands, token, policy))

        try:
            return self._operation(lambda: with_command_policy(exception, invoke, self))
        finally:
            del exception

    def _steps(self, invoke: Callable[[], _Result]) -> _Result:
        # Receipts include nested calls that returned before the interruption.
        current = self._series.current
        if current is not None:
            receipts, start, key = current.confirmed, current.start, current.key
        else:
            receipts, start, key = self._cleanup_results, 0, next(_Receipts._keys)
        try:
            return invoke()
        except IsolateChainInterruptedError as error:
            if not self._owns_loss(error):
                raise
            # A worker can return another part of this isolate's chain.
            # Synchronous callbacks already share the same receipt list.
            report = error._with_results(_merge_results(receipts[start:], error.results))
        except IsolateLostError as error:
            if error._callback_origin and not self._owns_loss(error):
                raise
            if len(receipts) > start:
                raise error._interrupted(receipts[start:]) from error
            raise
        except MutacompError as error:
            origin = error._receipt_origin
            child = self._direct_report(error)
            denied = self._lost and isinstance(error, (InvalidTokenError, PermissionDeniedError))
            if origin is not None:
                if origin[0] is not self._identity or origin[1] <= key:
                    raise
                # A worker may have confirmed more work before re-raising.
                # DELETE's report deliberately omits those later diagnostics.
                nested = error.results
            elif child is not None and (child.key > key or denied):
                nested = child.results
            elif self._closed and (isinstance(error, IsolateClosedError) or (not error.results and len(receipts) > start)):
                nested = ()
            else:
                raise
            report = error._with_results(_merge_results(receipts[start:], nested))
        # Raising outside the handler preserves the original exception context.
        try:
            raise report
        finally:
            del report

    def _chain(self, commands: Tuple[str, ...], token: AbstractToken, policy: ExceptionPolicy) -> List[RunResultProtocol]:
        results: List[RunResultProtocol] = []
        managed = self._take_step() is not None
        for index, command in enumerate(commands):
            if self._can_submit(token):
                if managed:
                    self._series.step = index
                results.append(super().run(command, token=token, exception=policy))
            else:
                results.extend(super().chain(command, token=SimpleToken(cancelled=True), exception=policy))
                self._remember(results[-1])
        return results

    def install(self, *packages: str, token: AbstractToken = DefaultToken()) -> None:  # noqa: B008
        self._operation(lambda: self._steps(lambda: self._install(packages, token)))

    def _between_packages(self, poll: TokenPoll) -> bool:
        # The installation owns the stream. Even a new check can queue a
        # snapshot and wait for it, so bound both checks before the next pip.
        if type(poll.token) is DefaultToken:
            return True
        if not wait([poll.start()], timeout=self._api.settings.request_timeout).done:
            raise InterruptedInstallationError('Cancellation check did not finish between packages.')
        return self._can_submit(poll.token, poll)

    def _install(self, packages: Tuple[str, ...], token: AbstractToken) -> None:
        self._check_alive()
        with _CommandPoll(self, token) as poll:
            for index, package in enumerate(packages):
                allowed = self._between_packages(poll) if index else self._can_submit(token)
                if not allowed:
                    raise InterruptedInstallationError('Package installation was canceled.')
                if not package.strip() or '\0' in package:
                    raise ValueError('Package names must be nonempty strings without NUL.')
                command = _PIP_INSTALL + shlex.quote(package)
                self._validate_command(command)
                # Keep the stream from the first submission to the last ACK.
                # The initial token checks still allow independent operations.
                ready = self._between_packages(poll) if index else poll.acquire()
                if not ready:
                    raise InterruptedInstallationError('Package installation was canceled.')
                result = self._dispatch(command, poll, None)
                if result.killed_by_token:
                    raise InterruptedInstallationError('Package installation was canceled.')
                if not result.success:
                    raise CannotInstallDependencyError(f'The installation of package {package!r} failed (command: {command!r}).', result)

    def get_benchmarks(self) -> Benchmarks:
        self._check_alive()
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
        except RuntimeError as error:
            # Concurrent kill can close HTTPX between metadata retries.
            if self._closed:
                raise IsolateClosedError('The isolate is closed.') from error
            raise
        except MutacompError as error:
            raise MetadataError('Could not retrieve valid benchmark metadata.') from error
