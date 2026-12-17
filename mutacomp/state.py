"""Portable tar snapshots, without following files outside the source tree."""

import os
import stat
import tarfile
import unicodedata
from io import BytesIO
from pathlib import Path
from typing import List, NoReturn, Optional, Set, Tuple, cast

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


def _is_windows_reparse_directory(info: os.stat_result) -> bool:
    attributes = cast(object, getattr(info, 'st_file_attributes', 0))
    if not isinstance(attributes, int) or not attributes & 0x400:
        return False
    tag = cast(object, getattr(info, 'st_reparse_tag', None))
    return tag != 0xA000000C  # A directory symlink is handled through S_IFLNK; junction/reparse points are not.


def _case_insensitive(root: Path) -> bool:
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                name = entry.name
                swapped_name = ''.join(char.swapcase() if 'a' <= char <= 'z' or 'A' <= char <= 'Z' else char for char in name)
                if swapped_name == name:
                    continue
                try:
                    original = os.lstat(root / name)
                    swapped = os.lstat(root / swapped_name)
                except FileNotFoundError:
                    return False
                except OSError:
                    continue
                return (original.st_dev, original.st_ino) == (swapped.st_dev, swapped.st_ino)
    except OSError:
        return os.name == 'nt'
    return os.name == 'nt'


def _exclusion_spec(exclude: Optional[List[str]], ignore_case: bool) -> GitIgnoreSpec:
    lines = []
    for line in exclude or []:
        normalized = unicodedata.normalize('NFC', line)
        lines.append(normalized.casefold() if ignore_case else normalized)
    return GitIgnoreSpec.from_lines(lines)


def _matches(spec: GitIgnoreSpec, relative: str, is_directory: bool, ignore_case: bool) -> bool:
    candidate = unicodedata.normalize('NFC', relative)
    if ignore_case:
        candidate = candidate.casefold()
    return spec.match_file(candidate + ('/' if is_directory else ''))


def read_state(path: Path, exclude: Optional[List[str]], limit: int) -> bytes:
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
        ignore_case = _case_insensitive(root)
        spec = _exclusion_spec(exclude, ignore_case)
        archived_inodes: Set[Tuple[int, int]] = set()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for directory, dirs, files in os.walk(root, followlinks=False, onerror=_walk_error):
                for name in sorted(dirs + files):
                    item = Path(directory) / name
                    relative = item.relative_to(root).as_posix()
                    info = item.lstat()
                    kind = info.st_mode
                    is_directory = stat.S_ISDIR(kind)
                    regular = stat.S_ISREG(kind)
                    excluded = _matches(spec, relative, is_directory, ignore_case)
                    if is_directory and _is_windows_reparse_directory(info):
                        if name in dirs:
                            dirs.remove(name)
                        if not excluded:
                            raise StateError('State contains an unsupported directory junction or reparse point.')
                    elif not excluded:
                        if not is_directory and not regular and not stat.S_ISLNK(kind):
                            raise StateError('State contains an unsupported special file.')
                        linked = regular and info.st_nlink > 1 and (info.st_dev, info.st_ino) in archived_inodes
                        if regular and not linked and item.stat().st_size + buffer.tell() > limit:
                            raise StateError('Initial state exceeds the configured artifact limit.')
                        archive.add(item, arcname=relative, recursive=False, filter=portable)
                        if regular and info.st_ino:
                            archived_inodes.add((info.st_dev, info.st_ino))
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
