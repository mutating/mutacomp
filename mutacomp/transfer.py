"""Bounded messages and checksums shared by QUIC and the HTTP relay."""

import hashlib
import json
import time
from contextlib import suppress
from io import BytesIO
from typing import TYPE_CHECKING, Callable, Dict, Optional, cast

from cantok import AbstractToken

from mutacomp.callbacks import token_allows
from mutacomp.errors import (
    ChannelProtocolError,
    IsolateLostError,
    IsolateUnavailableError,
    OperationCancelledError,
    OperationTimeoutError,
    StateError,
)
from mutacomp.lease import HOST_NO_SPACE, NO_SPACE, Lease
from mutacomp.protocol import CHUNK_BYTES, JSON_BYTES, decode_json

if TYPE_CHECKING:  # pragma: no cover - static import only
    from mutacomp.channel import Channel

SNAPSHOT_NO_SPACE = 'Snapshot archive does not fit on the isolate disk. Increase the disk allocation or reduce the workspace size.'


def remaining(deadline: float) -> float:
    interval = deadline - time.perf_counter()
    if interval <= 0:
        raise OperationTimeoutError('The operation exceeded its time budget.')
    return interval


def check_allocation(token: AbstractToken) -> None:
    if not token_allows(token):
        raise OperationCancelledError('Isolate allocation was canceled.')


def message(**fields: object) -> bytes:
    encoded = json.dumps(fields, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')
    if len(encoded) > JSON_BYTES:
        raise ValueError('The command and environment exceed the agent message size limit.')
    return b'J' + encoded


def response(frame: bytes, op: str, operation_id: Optional[str] = None) -> Dict[str, object]:
    if not frame.startswith(b'J') or len(frame) > JSON_BYTES + 1:
        raise ChannelProtocolError('Expected a bounded JSON frame from the agent.')
    try:
        payload = decode_json(frame[1:])
    except (ValueError, RecursionError):
        raise ChannelProtocolError('Invalid agent response.') from None
    if not isinstance(payload, dict):
        raise ChannelProtocolError('Invalid agent response.')
    row = cast(Dict[str, object], payload)
    if row.get('op') == 'error':
        if op == 'received' and row.get('kind') == 'state':
            reason = row.get('error')
            raise StateError(reason if reason in (NO_SPACE, HOST_NO_SPACE) else 'The agent rejected the initial state.')
        if op == 'snapshot' and row.get('kind') == 'snapshot':
            raise IsolateUnavailableError(SNAPSHOT_NO_SPACE if row.get('error') == SNAPSHOT_NO_SPACE else 'The snapshot operation failed.')
        raise IsolateLostError('The agent could not complete the operation.')
    if row.get('op') != op or row.get('id') != operation_id:
        raise ChannelProtocolError('The agent replied to a different operation.')
    return row


class Transfer:
    def __init__(self, channel: 'Channel', lease: Lease, limit: int, timeout: int, poll_interval: float, local_limit: Optional[int]) -> None:  # noqa: PLR0913
        self.channel = channel
        self.lease = lease
        self.limit = limit
        self.local_limit = local_limit
        self.timeout = timeout
        self.poll_interval = poll_interval

    def send(self, frame: bytes, deadline: float, *, on_submit: Optional[Callable[[], None]] = None) -> None:
        self.lease.check()
        timeout = remaining(deadline)
        if on_submit is None:
            self.channel.send(frame, timeout)
        else:
            self.channel.send(frame, timeout, on_submit=on_submit)

    def receive(self, deadline: float, check: Optional[Callable[[], None]] = None) -> bytes:
        while True:
            if check is not None:
                check()
            lease_remaining = self.lease.check()
            frame = self.channel.receive(min(remaining(deadline), self.poll_interval, lease_remaining))
            if frame is not None:
                try:
                    remaining(deadline)
                    return frame
                finally:
                    del frame

    def upload(self, state: bytes, checksum: str, token: AbstractToken) -> None:
        deadline = time.perf_counter() + self.timeout
        check_allocation(token)
        self.send(message(op='state', size=len(state), sha256=checksum), deadline)
        for offset in range(0, len(state), CHUNK_BYTES):
            check_allocation(token)
            # Staging can fail immediately after the header. Keep one
            # pending read across all chunks, including the first.
            early = self.channel.receive(0)
            if early is not None:
                response(early, 'received')
                raise ChannelProtocolError('The agent confirmed an incomplete state.')
            completed = self.channel.pending_read()
            try:
                self.send(b'B' + memoryview(state)[offset:offset + CHUNK_BYTES], deadline)
            except IsolateLostError as failure:
                if failure._callback_origin:
                    raise  # The upload cannot resolve a lost callback command.
                # The pending read can finish while a write fails. Only a
                # confirmed rejection takes precedence over the lost send.
                early = completed()
                if early is not None:
                    with suppress(IsolateLostError):
                        response(early, 'received')
                raise
            finally:
                del completed
        response(self.receive(deadline, lambda: check_allocation(token)), 'received')

    def download(self, info: Dict[str, object], deadline: float) -> bytes:
        size = info.get('size')
        checksum = info.get('sha256')
        if type(size) is not int or not 0 <= size <= self.limit:
            raise ChannelProtocolError('Invalid or excessive artifact size.')
        if self.local_limit is not None and size > self.local_limit:
            raise StateError(f'Download exceeds the local artifact limit of {self.local_limit} bytes.')
        if not isinstance(checksum, str) or len(checksum) != 64:
            raise ChannelProtocolError('Invalid artifact checksum.')
        digest = hashlib.sha256()
        with BytesIO() as data:
            while data.tell() < size:
                frame = self.receive(deadline)
                try:
                    if not frame.startswith(b'B') or not 1 < len(frame) <= 1 + min(CHUNK_BYTES, size - data.tell()):
                        raise ChannelProtocolError('Invalid artifact chunk.')
                    with memoryview(frame)[1:] as chunk:
                        digest.update(chunk)
                        data.write(chunk)
                finally:
                    del frame
            if checksum != digest.hexdigest():
                raise ChannelProtocolError('Artifact checksum verification failed.')
            return data.getvalue()
