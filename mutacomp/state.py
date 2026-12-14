"""Portable tar snapshots, without following files outside the source tree."""

import os
import stat
import tarfile
import unicodedata
from io import BytesIO
from pathlib import Path
from typing import List, NoReturn, Optional

from pathspec import GitIgnoreSpec

from mutacomp.errors import StateError


def _walk_error(error: OSError) -> NoReturn:
    raise error


def _actual_name(parent: Path, name: str) -> Path:
    try:
        entries = [entry.name for entry in os.scandir(parent)]
    except OSError:
        return parent / name
    if name in entries:
        return parent / name
    normalized = unicodedata.normalize('NFC', name).casefold()
    matches = [entry for entry in entries if unicodedata.normalize('NFC', entry).casefold() == normalized]
    return parent / matches[0] if len(matches) == 1 else parent / name


def _relative_to_root(root: Path, target: Path) -> Optional[Path]:
    current = target
    names: List[str] = []
    while not current.samefile(root):
        parent = current.parent
        if parent == current:
            return None
        names.append(current.name)
        current = parent
    relative = root
    for name in reversed(names):
        relative = _actual_name(relative, name)
    return relative


def read_state(path: Path, exclude: Optional[List[str]], limit: int) -> bytes:
    spec = GitIgnoreSpec.from_lines(exclude or [])
    buffer = BytesIO()

    def portable(info: tarfile.TarInfo) -> tarfile.TarInfo:
        if info.issym():
            item = root / info.name
            target = item.resolve(strict=True)
            relative = _relative_to_root(root, target)
            if relative is None:
                raise StateError('A state symlink points outside the source tree.')
            info.linkname = os.path.relpath(relative, item.parent).replace(os.sep, '/')
        return info

    try:
        if not path.is_dir():
            raise StateError('The state root must be an existing directory.')
        root = path.resolve()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for directory, dirs, files in os.walk(root, followlinks=False, onerror=_walk_error):
                for name in sorted(dirs + files):
                    item = Path(directory) / name
                    relative = item.relative_to(root).as_posix()
                    kind = item.lstat().st_mode
                    is_directory = stat.S_ISDIR(kind)
                    if not spec.match_file(relative + ('/' if is_directory else '')):
                        if not is_directory and not stat.S_ISREG(kind) and not stat.S_ISLNK(kind):
                            raise StateError('State contains an unsupported special file.')
                        if stat.S_ISREG(kind) and item.stat().st_size + buffer.tell() > limit:
                            raise StateError('Initial state exceeds the configured artifact limit.')
                        archive.add(item, arcname=relative, recursive=False, filter=portable)
                        if buffer.tell() > limit:
                            raise StateError('Initial state exceeds the configured artifact limit.')
                    elif name in dirs:
                        dirs.remove(name)
    except (OSError, RuntimeError, ValueError, tarfile.TarError):
        raise StateError('Could not read the initial state safely.') from None
    state = buffer.getvalue()
    if len(state) > limit:
        raise StateError('Initial state exceeds the configured artifact limit.')
    return state
