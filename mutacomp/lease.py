"""Maintain the API reservation independently of the data stream."""

import threading
import time
from typing import Callable, Dict, Optional, Sequence

from throng.abstracts.results import RunResultProtocol

from mutacomp.api import API, Reply
from mutacomp.errors import (
    APIError,
    InvalidTokenError,
    IsolateLeaseExpiredError,
    IsolateLostError,
    MutacompError,
    PermissionDeniedError,
    ProtocolError,
    ServerUnavailableError,
    StateError,
)
from mutacomp.protocol import identifier, text, when

HOST_NO_SPACE = 'Insufficient disk space to receive the state archive'
NO_SPACE = 'NoSpace: State archive does not fit on the isolate disk. Increase the disk allocation or reduce the archive size.'


# The guest reports both tar refusals and transient I/O failures as
# RuntimeFailed. Only these exact, path-free format errors are definitive.
_ARCHIVE_ERRORS = frozenset('RuntimeFailed: ' + reason for reason in (
    'Empty state is not a tar archive', 'Truncated tar header', 'Truncated tar', 'Too many archive entries',
    'Invalid UTF-8 in tar header', 'Invalid tar number', 'Invalid tar checksum', 'Oversized tar metadata',
    'Unsupported tar size override', 'Sparse archive not supported', 'Invalid archive root', 'Duplicate archive entry',
    'Directory with body', 'Unsafe symbolic link', 'Escaping symbolic link', 'Hard link with body', 'Unsafe hard link',
    'Path escapes workspace', 'Symlink escapes workspace', 'Unsupported archive entry type',
    'Invalid archive modification time', 'Archive modification time overflow', 'Invalid PAX header',
    'Missing PAX record terminator', 'Invalid UTF-8 in PAX header', 'Invalid PAX record',
))


class Lease:
    def __init__(self, api: API, isolate_id: str, reply: Reply) -> None:
        self._api = api
        self._path = 'isolates/' + isolate_id
        self.isolate_id = isolate_id
        self._stop = threading.Event()
        self.on_failure: Optional[Callable[[], None]] = None
        self._failure: Optional[MutacompError] = None
        self._deadline = self._expiry(reply)
        self._worker = threading.Thread(target=self._renew, name='mutacomp-lease', daemon=True)
        self._worker.start()

    def validate(self, payload: Dict[str, object]) -> str:
        if identifier(payload.get('id')) != self.isolate_id:
            raise ProtocolError('The API returned a different isolate.')
        status = text(payload.get('status'))
        if status in ('failed', 'destroyed', 'destroying'):
            error = payload.get('error')
            if error == 'Protocol: ' + HOST_NO_SPACE:
                raise StateError(HOST_NO_SPACE)
            if error == NO_SPACE:
                raise StateError(NO_SPACE)
            if isinstance(error, str) and error in _ARCHIVE_ERRORS:
                raise StateError('Invalid state archive: ' + error.split(': ', 1)[1])
            if error in ('lease_expired', 'isolate_expired'):
                raise IsolateLeaseExpiredError('The API reports that the isolate lease expired.')
            raise IsolateLostError('The remote isolate is no longer available.')
        if status not in ('provisioning', 'ready'):
            raise ProtocolError('The API returned an invalid isolate status.')
        return status

    def _expiry(self, reply: Reply) -> float:
        payload = reply.mapping()
        self.validate(payload)
        deadline = reply.deadline(when(payload.get('expires_at')))
        if time.perf_counter() >= deadline:
            raise IsolateLeaseExpiredError('The isolate lease expired.')
        return deadline

    def _renew(self) -> None:
        try:
            while True:
                delay = min(self._api.settings.renew_interval, (self._deadline - time.perf_counter()) / 3)
                if self._stop.wait(max(0.0, delay)):
                    return
                self.check()
                try:
                    self._deadline = self._expiry(self._api.request('POST', self._path + '/renew', attempts=1))
                except ServerUnavailableError:
                    # A temporary API outage cannot shorten the already confirmed lease.
                    # Continue P2P work until the original deadline, without busy polling.
                    if self._stop.wait(min(1.0, max(0.0, self._deadline - time.perf_counter()))):
                        return
                except APIError as error:
                    if error.status_code == 409:
                        # A failed restore can race the foreground readiness poll.
                        self.validate(self._api.request('GET', self._path).mapping())
                    raise
        except (InvalidTokenError, PermissionDeniedError, IsolateLostError, StateError) as failure:
            self._failure = failure
        except Exception as failure:  # noqa: BLE001 - propagate worker failures to the caller.
            self._failure = IsolateLostError('The API could not renew the isolate lease.')
            self._failure.__cause__ = failure
        self._stop.set()
        # An idle pool may keep a dead isolate indefinitely.
        if self.on_failure is not None:
            self.on_failure()

    def check_denial(self, results: Sequence[RunResultProtocol] = ()) -> None:
        """Preserve a confirmed refusal when a pending exchange loses its channel."""
        if isinstance(self._failure, (InvalidTokenError, PermissionDeniedError)):
            raise self._failure._with_results(results)

    def check(self) -> float:
        if self._failure is not None:
            # Each observer can attach its own receipts and traceback.
            raise self._failure._with_results(())
        remaining = self._deadline - time.perf_counter()
        if remaining <= 0:
            raise IsolateLeaseExpiredError('The isolate lease expired.')
        return remaining

    def stop(self) -> None:
        self._stop.set()
        self._worker.join()
