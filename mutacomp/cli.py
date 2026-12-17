"""The mutacomp executable delegates initialization and diagnostics to its manager."""

import argparse
import sys
from typing import Callable, NoReturn, Optional, Sequence, cast

from mutacomp.errors import AuthenticationCancelledError, MutacompError
from mutacomp.manager import MutacompManager
from mutacomp.streams import write


class _Formatter(argparse.HelpFormatter):
    """Argparse color probing can inspect a closed stdout before CLI stream handling."""

    def _set_color(self, *_args: object, **_kwargs: object) -> None:
        setter = cast(
            Optional[Callable[[object, object], None]],
            getattr(argparse.HelpFormatter, '_set_color', None),
        ) or (lambda _self, _color: None)
        setter(self, False)


class _Parser(argparse.ArgumentParser):
    def _get_formatter(self, *_args: object, **_kwargs: object) -> argparse.HelpFormatter:
        return _Formatter(prog=self.prog)

    def _print_message(self, message: Optional[str], file: object = None) -> None:
        if message:
            stream = file if file is not None else (sys.stdout if sys.stdout is not None else sys.stderr)
            write(stream, message)

    def error(self, message: str) -> NoReturn:
        write(sys.stderr, self.format_usage())
        write(sys.stderr, f'{self.prog}: error: {message}\n')
        self.exit(2)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _Parser(prog='mutacomp', description='Mutating Compute credentials and connectivity')
    parser.add_argument('command', choices=('init', 'status'))
    arguments = parser.parse_args(argv)
    try:
        manager = MutacompManager()
    except Exception:  # noqa: BLE001 - configuration providers expose different parser/IO errors.
        write(sys.stderr, 'Invalid Mutating Compute configuration. Check MUTACOMP_* and mutacomp configuration files.\n')
        return 1
    try:
        if cast(str, arguments.command) == 'init':
            manager.init()
            return 0
        status = manager.status()
        connection = 'connected' if status.server_connected else 'disconnected'
        readiness = 'ready' if status.server_ready else 'not ready'
        if status.token_available is None:
            credential = 'unknown availability'
        elif not status.token_available:
            credential = 'missing'
        elif status.token_valid is None:
            credential = 'unknown validity'
        else:
            credential = 'valid' if status.token_valid else 'invalid or insufficient permissions'
        source = f' ({status.token_source})' if status.token_source is not None else ''
        lines = [f'Server: {connection}, {readiness}', f'Token: {credential}{source}']
        if status.error is not None:
            lines.append(status.error)
        if not write(sys.stdout, '\n'.join(lines) + '\n'):
            return 1
        return 0 if status.server_ready and status.token_valid else 1
    except (AuthenticationCancelledError, KeyboardInterrupt):
        write(sys.stderr, 'Initialization cancelled.\n')
        return 130
    except MutacompError as error:
        write(sys.stderr, str(error) + '\n')
        return 1

