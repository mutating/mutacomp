"""Small strict decoders for the API's untrusted JSON boundary."""

import json
import re
import sys
from datetime import datetime, timezone
from typing import Dict, List, NoReturn, Optional, Tuple, cast
from uuid import UUID

from mutacomp.errors import ProtocolError

CHUNK_BYTES = 512 * 1024
# Allow two JSON bytes per command character removed during argv splitting.
JSON_BYTES = (2 << 20) + 2 * 65_536


def _constant(_value: str) -> NoReturn:
    raise ValueError('Non-finite JSON constant.')


def _unique(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    parsed = dict(pairs)
    if len(parsed) != len(pairs):
        raise ValueError('Duplicate JSON key.')
    return parsed


def decode_json(data: bytes) -> object:
    return cast(object, json.loads(data.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_constant))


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
