"""Plugin errors are compatible with throng's common exception boundary."""

from typing import Dict, Optional, Sequence, Tuple

from throng.abstracts.results import RunResultProtocol
from throng.errors import InfrastructureError, ThrongError


class MutacompError(ThrongError):
    """Base error for Mutating Compute."""

    results: Tuple[RunResultProtocol, ...] = ()
    _receipt_origin: Optional[Tuple[object, int]] = None

    def _with_results(self, results: Sequence[RunResultProtocol]) -> 'MutacompError':
        # A callback or a Future can still hold the original error. Copy the
        # report without re-running the constructor or changing exception links.
        args: Tuple[object, ...] = self.args
        report = BaseException.__new__(type(self), *args)
        target: Dict[str, object] = report.__dict__
        attributes: Dict[str, object] = self.__dict__
        target.update(attributes)
        report.__cause__ = self.__cause__
        report.__context__ = self.__context__
        report.__suppress_context__ = self.__suppress_context__
        report.__traceback__ = self.__traceback__
        report.results = tuple(results)
        return report


class APIError(MutacompError):
    """A sanitized API error, optionally identifying an uncertain operation."""

    def __init__(self, message: str, status_code: Optional[int] = None, idempotency_key: Optional[str] = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.idempotency_key = idempotency_key


class InvalidTokenError(APIError):
    """An explicitly supplied token is empty, malformed or rejected."""


class PermissionDeniedError(APIError):
    """The token lacks permission for the requested operation."""


class ServerUnavailableError(APIError):
    """The server could not confirm an operation within the retry budget."""


class MissingTokenError(MutacompError):
    """No credential is available."""


class KeyringError(MutacompError):
    """The credential vault could not be read or written."""


class AuthenticationCancelledError(MutacompError):
    """The user canceled credential replacement."""


class NonInteractiveError(MutacompError):
    """Hidden terminal input is unavailable."""


class ProtocolError(MutacompError):
    """An API response violates the wire contract."""


class UnconfirmedResponseError(APIError, ProtocolError, InfrastructureError):
    """A keyed operation may have succeeded, but its receipt is unusable."""


class StateError(MutacompError):
    """The state is invalid or a transfer exceeds a known local limit."""


class OperationCancelledError(MutacompError):
    """An allocation was canceled before it completed."""


class IsolateUnavailableError(MutacompError):
    """Provisioning or lease maintenance failed."""


class IsolateLostError(IsolateUnavailableError, InfrastructureError):
    """Throng may repeat the work on a fresh isolate, including uncertain commands."""

    _during_setup = False
    _already_lost = False
    _callback_origin: Optional[object] = None
    _loss_owner: Optional[object] = None

    def _interrupted(self, results: Sequence[RunResultProtocol]) -> 'IsolateChainInterruptedError':
        report = IsolateChainInterruptedError(results)
        report._already_lost = self._already_lost
        report._callback_origin = self._callback_origin
        return report


class IsolateLeaseExpiredError(IsolateLostError):
    """An expired lease requires a fresh isolate."""


class OperationTimeoutError(IsolateLostError):
    """A control operation exceeded its wait budget."""


class CancellationTimeoutError(IsolateLostError):
    """The agent did not confirm a command's cancellation."""


class ChannelProtocolError(IsolateLostError, ProtocolError):
    """The agent stream cannot safely continue after invalid data."""


class IsolateChainInterruptedError(IsolateLostError):
    """The isolate was lost after the chain returned results for some commands."""

    def __init__(self, results: Sequence[RunResultProtocol]) -> None:
        super().__init__('The isolate was lost after part of the command chain ran.')
        self.results = tuple(results)


class IsolateClosedError(MutacompError):
    """An operation requires a live isolate."""


class MetadataError(MutacompError):
    """Performance metadata is unavailable or malformed."""
