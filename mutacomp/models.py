"""Public results contain execution data and diagnostics, never API credentials."""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, cast

from throng.abstracts.results import SimpleRunResult


@dataclass
class MutacompResult(SimpleRunResult):
    # Preserve outcome evidence when a later step encounters lease loss.
    _isolate_lost = False
    _cancellation_reported = cast(Optional[bool], False)
    _timeout_cancel_requested_at = cast(Optional[datetime], None)

    id: Optional[str] = None
    status: str = 'cancelled'
    killed_by_token: bool = False
    error: Optional[str] = None
    stdout_bytes: Optional[bytes] = None
    stderr_bytes: Optional[bytes] = None


@dataclass(frozen=True)
class Status:
    server_connected: bool
    server_ready: bool
    token_available: Optional[bool]
    token_valid: Optional[bool]
    token_source: Optional[str] = None
    error: Optional[str] = None
