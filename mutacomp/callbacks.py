"""Keep lost commands visible across synchronous cancellation checks and retries."""

import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Callable, Optional, TypeVar

from cantok import AbstractToken, DefaultToken

from mutacomp.errors import IsolateLostError

_Result = TypeVar('_Result')


class _Loss:
    def __init__(self) -> None:
        self.error: Optional[IsolateLostError] = None
        self._lock = threading.Lock()

    def record(self, error: IsolateLostError) -> None:
        # Keep the first lost command. Its caller can later add a confirmed
        # prefix or an interrupted wait, including via a copy of the error.
        if error._callback_origin is None:
            error._callback_origin = object()
        with self._lock:
            first = self.error
            if first is None or first._callback_origin is error._callback_origin:
                self.error = error
            elif first._already_lost and first._loss_owner is error._loss_owner and not error._already_lost:
                # A diagnostic can finish while the failed command waits
                # for DELETE. Prefer that command's cause and receipts.
                self.error = error


class _Callback(threading.local):
    # A worker may inherit ContextVars on free-threaded Python. Only a
    # synchronous nested command belongs to this cancellation check.
    loss: Optional[_Loss] = None


_callback = _Callback()


def record_callback_loss(error: IsolateLostError) -> None:
    if _callback.loss is not None:
        _callback.loss.record(error)


def token_allows(token: AbstractToken, loss: Optional[_Loss] = None) -> bool:
    if type(token) is DefaultToken and loss is None:
        return True
    return callback_call(lambda: bool(token), loss)


def callback_call(invoke: Callable[[], _Result], loss: Optional[_Loss] = None) -> _Result:
    """Keep the first loss even if a callback suppresses or wraps a worker error."""
    previous = _callback.loss
    if loss is None:
        loss = _Loss()
    _callback.loss = loss
    try:
        try:
            result = invoke()
        except Exception as failure:
            if loss.error is None:
                # A callback can also wait on another thread's command.
                if not isinstance(failure, IsolateLostError):
                    raise
                loss.record(failure)
        else:
            if loss.error is None:
                return result
        # The callback may wrap the lost command or suppress its exception.
        assert loss.error is not None
        if previous is not None:
            previous.record(loss.error)
        raise loss.error
    finally:
        _callback.loss = previous
        # A recorded exception's traceback can reach this frame and the unsent archive.
        del loss, previous


def managed_call(invoke: Callable[[], _Result]) -> _Result:
    # Only the final failure belongs to an enclosing callback. This manager
    # can resolve intermediate command or setup losses through its own retry.
    previous, _callback.loss = _callback.loss, None
    try:
        return invoke()
    except IsolateLostError as error:
        if previous is not None:
            previous.record(error)
        raise
    finally:
        _callback.loss = previous
        del previous


class TokenPoll:
    """Keep reading the command reply while a token waits on a queued operation."""

    def __init__(self, token: AbstractToken, loss: Optional[_Loss] = None) -> None:
        self.token = token
        self._loss = loss
        self.pending: Optional[Future[bool]] = None
        self._worker: Optional[ThreadPoolExecutor] = None

    def start(self) -> 'Future[bool]':
        if self.pending is None:
            if self._worker is None:
                self._worker = ThreadPoolExecutor(1, thread_name_prefix='mutacomp-token')
            self.pending = self._worker.submit(token_allows, self.token, self._loss)
        return self.pending

    def allowed(self, queued: bool) -> bool:
        if not queued and self.pending is None:
            return token_allows(self.token, self._loss)
        return not self.start().done() or self.result()

    def result(self) -> bool:
        # The worker exception can reach this poll through its traceback.
        assert self.pending is not None
        try:
            return self.pending.result()
        finally:
            self.pending = None

    def close(self) -> None:
        if self._worker is not None:
            self._worker.shutdown()
