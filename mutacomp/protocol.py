"""Small strict decoders for the API's untrusted JSON boundary."""

import re
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional, cast
from uuid import UUID

from mutacomp.errors import (
    IsolateLeaseExpiredError,
    IsolateLostError,
    ProtocolError,
    _LossEvidence,
)

# The controller and Power Cell attach these reasons to isolates that can no longer accept work.
ISOLATE_LOSS_REASONS = frozenset((
    'agent_lease_expired', 'agent_quit', 'agent_restarted', 'battery', 'cancellation_failed', 'cancellation_unconfirmed', 'capacity_reduced',
    'cleanup_failed', 'cleanup_unconfirmed', 'computer_deleted', 'credential_rotated',
    'disabled', 'disk_unavailable', 'isolate_lost', 'lease_expired', 'logout', 'memory_pressure',
    'run_timeout', 'sleep', 'snapshot_timeout', 'thermal', 'user_switched',
))


def object_value(value: object) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise ProtocolError('Expected an API object.')
    return cast(Dict[str, object], value)


def array_value(value: object) -> List[object]:
    if not isinstance(value, list):
        raise ProtocolError('Expected an API array.')
    return cast(List[object], value)


def text(value: object) -> str:
    if not isinstance(value, str):
        raise ProtocolError('Expected an API string.')
    return value


def optional_text(value: object) -> Optional[str]:
    return None if value is None else text(value)


def isolate_failure(reason: object) -> Optional[IsolateLostError]:
    if isinstance(reason, str) and reason in ISOLATE_LOSS_REASONS:
        return IsolateLostError(f'The API reports that the isolate was lost ({reason}).')
    return None


def command_isolate_failure(status: str, reason: Optional[str]) -> Optional[IsolateLostError]:
    if status == 'isolate_failed':
        return isolate_failure(reason) or IsolateLostError('The API reports that the isolate failed.')
    if status in ('cancel_requested', 'cancelled', 'completed', 'failed', 'timed_out'):
        if reason == 'isolate_expired':
            loss: IsolateLostError = IsolateLeaseExpiredError('The API reports that the isolate lease expired during the command.')
            loss._evidence = _LossEvidence.PENDING_EXPIRY_CANCELLATION if status == 'cancel_requested' else _LossEvidence.TERMINAL_EXPIRY_CANCELLATION
            return loss
        if reason == 'isolate_deleted':
            loss = IsolateLostError('The API reports that the isolate was destroyed during the command.')
            loss._evidence = _LossEvidence.COMMAND_ISOLATE_DELETION
            return loss
    return None


def identifier(value: object) -> str:
    raw = text(value)
    try:
        return str(UUID(raw))
    except ValueError:
        raise ProtocolError('Invalid API resource identifier.') from None


_FRACTION = re.compile(r'\.(\d+)(?=[+-]\d{2}:\d{2}$)')
_COLON_LESS_OFFSET = re.compile(r'([+-]\d{2})(\d{2})$')


def when(value: object) -> datetime:
    try:
        normalized = text(value)
        if normalized.endswith(('Z', 'z')):
            normalized = normalized[:-1] + '+00:00'
        offset = _COLON_LESS_OFFSET.search(normalized)
        if offset is not None:
            normalized = normalized[:offset.start(1)] + offset.group(1) + ':' + offset.group(2)
        match = _FRACTION.search(normalized)
        if match is not None:
            digits = cast(str, match.group(1))
            normalized = normalized[:match.start(1)] + digits[:6].ljust(6, '0') + normalized[match.end(1):]
        date = datetime.fromisoformat(normalized)
        if date.tzinfo is None or date.utcoffset() is None:
            raise ProtocolError('An API timestamp must include its timezone.')
        return date.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ProtocolError('Invalid API timestamp.') from None


def number(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= sys.float_info.max:
        raise ProtocolError('Invalid benchmark score.')
    return float(value)
