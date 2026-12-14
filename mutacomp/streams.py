"""Best-effort terminal output which cannot turn a closed pipe into a traceback."""

import os
from contextlib import suppress
from typing import Callable, Optional, cast


def _silence(stream: object) -> None:
    try:
        descriptor = cast(Callable[[], int], getattr(stream, 'fileno'))()  # noqa: B009
        replacement = os.open(os.devnull, os.O_WRONLY)
    except (AttributeError, OSError, TypeError, ValueError):
        return
    if replacement != descriptor:
        try:
            with suppress(OSError):
                os.dup2(replacement, descriptor)
        finally:
            with suppress(OSError):
                os.close(replacement)


def write(stream: object, text: str) -> bool:
    method = cast(Optional[Callable[[str], object]], getattr(stream, 'write', None))
    if method is None:
        return False
    try:
        method(text)
        flush = cast(Optional[Callable[[], object]], getattr(stream, 'flush', None))
        if flush is not None:
            flush()
        return True
    except (AttributeError, BrokenPipeError, OSError, TypeError, ValueError):
        _silence(stream)
        return False
