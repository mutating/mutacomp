"""Plugin errors are compatible with throng's common exception boundary."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum
from typing import FrozenSet, Iterator, Optional, Sequence, Set, Tuple

from throng.abstracts.results import RunResultProtocol
from throng.errors import InfrastructureError, ThrongError


@dataclass(eq=False, frozen=True)
class _WorkIdentity:
    generation: int = 0


class MutacompError(ThrongError):
    """Base error for Mutating Compute."""

    results: Tuple[RunResultProtocol, ...] = ()
    _from_operation = False
    _lease_owner: Optional[object] = None
    _lease_source: Optional[object] = None
    _preaccept_origin: Optional[Tuple[_WorkIdentity, ...]] = None
    _work_origin: Optional[Tuple[_WorkIdentity, ...]] = None
    _work_failed_generation: Optional[int] = None


@dataclass(eq=False)
class _CommandUncertainty:
    unconfirmed: bool = False
    # A token callback publishes None while running and its settled outcome on return.
    callback_unconfirmed: Optional[bool] = False
    callbacks: FrozenSet['_CommandUncertainty'] = frozenset()

    def include(self, other: '_CommandUncertainty') -> None:
        callbacks = other.callbacks
        if other.unconfirmed:
            self.unconfirmed = True
        self.callbacks |= callbacks

    def watch_callback(self, callback: '_CommandUncertainty') -> None:
        if callback.has_unconfirmed():
            self.callbacks |= {callback}

    def include_pending(self, other: '_CommandUncertainty') -> None:
        self.include(other)
        self.compact()

    def compact(self) -> None:
        if self.has_unconfirmed(include_active=False):
            self.unconfirmed = True
            self.callbacks = frozenset()
        else:
            self.callbacks = frozenset(callback for callback in self.callbacks if callback.has_unconfirmed())

    def has_unconfirmed(self, *, include_active: bool = True) -> bool:
        pending = [self]
        seen: Set['_CommandUncertainty'] = set()
        while pending:
            outcome = pending.pop()
            # Compaction can clear the children after making their settled uncertainty durable.
            callbacks = outcome.callbacks
            callback = outcome.callback_unconfirmed
            if outcome.unconfirmed or callback is True or (include_active and callback is None):
                return True
            if outcome not in seen:
                seen.add(outcome)
                pending.extend(callbacks)
        return False


@dataclass
class _IsolateCleanup:
    loss: Optional['IsolateLostError'] = None
    request_error: Optional[MutacompError] = None
    expiry_checked: bool = False
    uncertainty: _CommandUncertainty = field(default_factory=_CommandUncertainty)
    interruption: Optional[MutacompError] = None
    results: Tuple[RunResultProtocol, ...] = ()
    previous_results: Tuple[RunResultProtocol, ...] = ()
    previous_cleanup: Optional['_IsolateCleanup'] = None
    work_identity: _WorkIdentity = field(default_factory=_WorkIdentity)
    work_origin: Tuple[_WorkIdentity, ...] = field(init=False)

    def __post_init__(self) -> None:
        parent = self.previous_cleanup.work_origin if self.previous_cleanup is not None else ()
        self.work_origin = (self.work_identity, *parent)

    def _ancestry(self) -> Iterator['_IsolateCleanup']:
        cleanup: Optional[_IsolateCleanup] = self
        while cleanup is not None:
            yield cleanup
            cleanup = cleanup.previous_cleanup

    def follows(self, earlier: '_IsolateCleanup') -> bool:
        return earlier.work_identity in self.work_origin

    def has_unconfirmed_command(self, *, include_active: bool = True) -> bool:
        return any(cleanup.uncertainty.has_unconfirmed(include_active=include_active) for cleanup in self._ancestry())

    def copy_uncertainty(self) -> _CommandUncertainty:
        uncertainty = _CommandUncertainty()
        for cleanup in self._ancestry():
            uncertainty.include(cleanup.uncertainty)
        return uncertainty

    def can_retry(self, error: Optional[BaseException]) -> bool:
        return (
            isinstance(error, MutacompError) and not error.results and error._preaccept_origin is self.work_origin
            and self.request_error is error and not self.has_unconfirmed_command()
            and not any(cleanup.results for cleanup in self._ancestry())
        )


@dataclass(frozen=True)
class _RejectedLease:
    action: str
    expires_at: Optional[datetime]
    earlier_attempt_uncertain: bool = False


class APIError(MutacompError):
    """A sanitized API error, optionally identifying an uncertain operation."""

    _attempt_count = 1
    _isolate_state_conflict: Optional[_RejectedLease] = None
    _command_quota_exceeded = False
    _earlier_attempt_uncertain = False
    _possibly_sent_at: Optional[float] = None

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

    _conflicting_operation = False


class StateError(MutacompError):
    """Initial state cannot be safely represented as a tar archive."""


class OperationCancelledError(MutacompError):
    """An allocation was canceled before it completed."""


class OperationTimeoutError(MutacompError):
    """A control operation exceeded its wait budget."""


class CancellationTimeoutError(MutacompError):
    """The API did not confirm a command's cancellation."""


class IsolateUnavailableError(MutacompError):
    """Provisioning or lease maintenance failed."""


class _LossEvidence(IntEnum):
    """Order observations by how specifically they identify the loss."""

    UNATTRIBUTED_DESTRUCTION = 1
    LEASE_DEADLINE = 2
    OBSERVED_LEASE_EXPIRY = 3
    PENDING_EXPIRY_CANCELLATION = 4
    CONFIRMED_LEASE_EXPIRY = 5
    CONFIRMED_ISOLATE_LOSS = 6
    COMMAND_ISOLATE_DELETION = 7
    TERMINAL_EXPIRY_CANCELLATION = 8


class IsolateLostError(IsolateUnavailableError, InfrastructureError):
    """The remote isolate can no longer be used and must be recreated."""

    _evidence = _LossEvidence.CONFIRMED_ISOLATE_LOSS


class IsolateLeaseExpiredError(IsolateLostError):
    """An expired lease requires a fresh isolate."""

    _evidence = _LossEvidence.CONFIRMED_LEASE_EXPIRY
    _lease_expires_at: Optional[datetime] = None

    def _confirms_expired_by(self, observed_at: Optional[datetime]) -> bool:
        return (
            self._evidence == _LossEvidence.CONFIRMED_LEASE_EXPIRY
            and self._lease_expires_at is not None and observed_at is not None
            and self._lease_expires_at <= observed_at
        )


class _LeaseStateUnconfirmedError(IsolateUnavailableError):
    """The prior lease expiry cannot establish the isolate's current state."""

    def __init__(self, message: str, *, observed_ready: bool = False) -> None:
        super().__init__(message)
        self.observed_ready = observed_ready


class IsolateChainInterruptedError(IsolateUnavailableError):
    """The isolate was lost after the chain returned results for some commands."""

    def __init__(self, results: Sequence[RunResultProtocol]) -> None:
        super().__init__('The isolate was lost after part of the command chain ran.')
        self.results = tuple(results)


class IsolateClosedError(MutacompError):
    """An operation requires a live isolate."""


class MetadataError(MutacompError):
    """Performance metadata is unavailable or malformed."""
