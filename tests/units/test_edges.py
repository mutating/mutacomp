"""Failure boundaries, protocol validation and cleanup remain observable to callers."""

import gc
import hashlib
import json
import os
import stat
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from io import BytesIO
from pathlib import Path
from tarfile import open as open_tar
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from cantok import ConditionToken, SimpleToken
from throng.errors import InfrastructureError, InterruptedInstallationError

import mutacomp.api as api_module
from mutacomp import MutacompManager, Settings
from mutacomp.api import API, Reply, ServerClock
from mutacomp.errors import (
    APIError,
    IsolateUnavailableError,
    MetadataError,
    MissingTokenError,
    OperationCancelledError,
    OperationTimeoutError,
    ProtocolError,
    StateError,
)
from mutacomp.protocol import when
from mutacomp.state import (
    _actual_name,
    _case_insensitive,
    _exclusion_spec,
    _is_windows_reparse_directory,
    _matches,
    _relative_to_root,
)
from tests.units.test_execution import result


def test_changed_api_endpoint_uses_its_own_keyring_namespace(api_stub, clean_environment):
    """Changing a manager's settings must not send a previous server's stored token elsewhere."""
    clean_environment.values['mutacomp:https://api.mutating.tech/v1', 'MUTACOMP_TOKEN'] = 'old-server-secret'
    manager = MutacompManager()
    manager.settings.api_url = 'https://another.invalid/v1'
    with pytest.raises(MissingTokenError):
        manager.get(b'state')
    assert not api_stub.requests


@pytest.mark.parametrize('phase', ['stat', 'resolve', 'walk'])
def test_unreadable_subdirectory_does_not_silently_disappear(phase, tmp_path, monkeypatch):
    """Prevent root permission errors from escaping StateError or silently producing partial state."""
    manager = MutacompManager(tmp_path)
    def walk(_root, *, onerror=None, **_kwargs):
        if onerror is not None:
            onerror(PermissionError('unreadable source directory'))
        return iter([])
    def denied(_path):
        raise PermissionError('unreadable state root')
    with monkeypatch.context() as patch:
        if phase == 'walk':
            patch.setattr(os, 'walk', walk)
        else:
            patch.setattr(Path, 'is_dir' if phase == 'stat' else 'resolve', denied)
        with pytest.raises(StateError):
            manager.read()


@pytest.mark.parametrize('absolute', [False, True])
@pytest.mark.parametrize('nested', [False, True])
@pytest.mark.parametrize('target_kind', ['file', 'directory'])
def test_internal_symlinks_remain_portable(tmp_path, absolute, nested, target_kind):
    """Prevent invalid Windows relative links and duplicated directory-link archive entries."""
    target = tmp_path / 'target'
    if target_kind == 'directory':
        target.mkdir()
        (target / 'data').write_text('payload')
    else:
        target.write_text('payload')
    directory = tmp_path / 'nested' if nested else tmp_path
    directory.mkdir(exist_ok=True)
    expected = '../target' if nested else 'target'
    try:
        (directory / 'link').symlink_to(target if absolute else Path(expected), target_is_directory=target_kind == 'directory')
    except OSError:
        pytest.skip('Symlink privileges unavailable')
    with open_tar(fileobj=BytesIO(MutacompManager(tmp_path).read())) as archive:
        link = archive.getmember('nested/link' if nested else 'link')
        assert link.issym()
        assert link.linkname == expected
        names = {'target', 'nested/link' if nested else 'link'}
        if nested:
            names.add('nested')
        if target_kind == 'directory':
            names.add('target/data')
        archive_names = archive.getnames()
        assert len(archive_names) == len(set(archive_names))
        assert set(archive_names) == names


def test_symlink_component_names_use_the_on_disk_case(tmp_path):
    """A case-variant internal link must stay inside and get portable casing."""
    probe = tmp_path / 'case-probe'
    probe.write_text('probe')
    if not (tmp_path / 'CASE-PROBE').exists():
        pytest.skip('A case-insensitive filesystem is required')
    root = tmp_path / 'CaseRoot'
    target = root / 'Target.txt'
    directory = root / 'Sub'
    directory.mkdir(parents=True)
    target.write_text('payload')
    try:
        (directory / 'link').symlink_to(str(target).swapcase())
    except OSError:
        pytest.skip('Symlink privileges unavailable')
    with open_tar(fileobj=BytesIO(MutacompManager(root).read())) as archive:
        link = archive.getmember('Sub/link')
        assert link.issym()
        assert link.linkname == '../Target.txt'


def test_symlink_component_lookup_is_case_insensitive_and_best_effort(tmp_path, monkeypatch):
    target = tmp_path / 'Target.txt'
    target.write_text('payload')
    assert _actual_name(tmp_path, 'Target.txt') == target
    assert _actual_name(tmp_path, 'TARGET.TXT') == target
    assert _actual_name(tmp_path, 'Cafe\u0301.txt') == tmp_path / 'Cafe\u0301.txt'
    normalized = tmp_path / 'Café.txt'
    normalized.write_text('payload')
    assert _actual_name(tmp_path, 'Cafe\u0301.txt') == normalized
    assert _actual_name(tmp_path, 'Missing.txt') == tmp_path / 'Missing.txt'
    monkeypatch.setattr(os, 'scandir', lambda _path: (_ for _ in ()).throw(PermissionError('denied')))
    assert _actual_name(tmp_path, 'TARGET.TXT') == tmp_path / 'TARGET.TXT'


def test_ambiguous_symlink_component_case_is_not_guessed(tmp_path, monkeypatch):
    monkeypatch.setattr(os, 'scandir', lambda _path: iter([
        SimpleNamespace(name='Target.txt'), SimpleNamespace(name='target.txt'),
    ]))
    assert _actual_name(tmp_path, 'TARGET.TXT') == tmp_path / 'TARGET.TXT'


def test_symlink_component_names_use_normalized_unicode(tmp_path):
    """A normalization-variant internal link must get a portable archive linkname."""
    root = tmp_path / 'Root'
    target = root / 'Café.txt'
    directory = root / 'Sub'
    directory.mkdir(parents=True)
    target.write_text('payload')
    if not (root / 'Cafe\u0301.txt').exists():
        pytest.skip('A normalization-insensitive filesystem is required')
    try:
        (directory / 'link').symlink_to(str(root / 'Cafe\u0301.txt'))
    except OSError:
        pytest.skip('Symlink privileges unavailable')
    with open_tar(fileobj=BytesIO(MutacompManager(root).read())) as archive:
        link = archive.getmember('Sub/link')
        assert link.issym()
        assert link.linkname == '../Café.txt'


def test_relative_target_distinguishes_inside_and_outside(tmp_path):
    root = tmp_path / 'root'
    target = root / 'nested' / 'target'
    target.parent.mkdir(parents=True)
    target.write_text('payload')
    assert _relative_to_root(root, target) == target
    assert _relative_to_root(root, tmp_path) is None


def test_exclusions_normalize_case_and_unicode():
    spec = _exclusion_spec(['Secret.txt', 'Café.txt', '!keep.txt'], True)
    assert _matches(spec, 'Secret.txt', False, True)
    assert _matches(spec, 'secret.txt', False, True)
    assert _matches(spec, 'Cafe\u0301.txt', False, True)
    assert not _matches(spec, 'other.txt', False, True)
    assert not _matches(spec, 'keep.txt', False, True)
    normalized = _exclusion_spec(['Café.txt'], False)
    assert _matches(normalized, 'Cafe\u0301.txt', False, False)
    assert not _matches(normalized, 'café.txt', False, False)
    decomposed = _exclusion_spec(['Cafe\u0301.txt'], False)
    assert _matches(decomposed, 'Café.txt', False, False)
    assert _matches(decomposed, 'Cafe\u0301.txt', False, False)


def test_case_insensitive_probe_is_best_effort(tmp_path, monkeypatch):
    empty = tmp_path / 'Empty'
    empty.mkdir()
    assert _case_insensitive(empty) is (os.name == 'nt')
    digits = tmp_path / 'Digits'
    digits.mkdir()
    (digits / '123').write_text('digits')
    assert _case_insensitive(digits) is (os.name == 'nt')
    assert _case_insensitive(tmp_path / 'missing') is (os.name == 'nt')
    (digits / 'Probe.txt').write_text('probe')
    with monkeypatch.context() as scope:
        scope.setattr(os, 'lstat', lambda _path: (_ for _ in ()).throw(OSError('unavailable')))
        assert _case_insensitive(digits) is (os.name == 'nt')


def test_case_insensitive_probe_uses_root_entries_not_ancestors(tmp_path, monkeypatch):
    root = tmp_path / 'RootCase'
    root.mkdir()
    child = root / 'Probe.txt'
    child.write_text('probe')
    swapped = root / 'pROBE.TXT'
    original_lstat = os.lstat

    def missing_swapped(path):
        if Path(path) == swapped:
            raise FileNotFoundError
        return original_lstat(path)

    with monkeypatch.context() as scope:
        scope.setattr(os, 'lstat', missing_swapped)
        assert not _case_insensitive(root)

    def aliased_swapped(path):
        if Path(path) == swapped:
            return original_lstat(child)
        return original_lstat(path)

    with monkeypatch.context() as scope:
        scope.setattr(os, 'lstat', aliased_swapped)
        assert _case_insensitive(root)


def test_exclusions_match_host_case_aliases(tmp_path):
    root = tmp_path / 'CaseRoot'
    root.mkdir()
    (root / 'Secret.txt').write_text('secret')
    (root / 'keep.txt').write_text('keep')
    case_insensitive = (root / 'secret.txt').exists()
    with open_tar(fileobj=BytesIO(MutacompManager(root, exclude=['secret.txt']).read())) as archive:
        names = set(archive.getnames())
    assert ('Secret.txt' not in names) is case_insensitive
    assert 'keep.txt' in names


def test_exclusions_match_case_with_a_unicode_root_name(tmp_path):
    root = tmp_path / '\u0131stanbul'
    root.mkdir()
    (root / 'Secret.txt').write_text('secret')
    (root / 'keep.txt').write_text('keep')
    if not (root / 'secret.txt').exists():
        pytest.skip('A case-insensitive filesystem is required')
    with open_tar(fileobj=BytesIO(MutacompManager(root, exclude=['secret.txt']).read())) as archive:
        assert set(archive.getnames()) == {'keep.txt'}


@pytest.mark.parametrize('pattern', ['Café.txt', 'Cafe\u0301.txt'])
def test_exclusions_match_host_unicode_aliases(pattern, tmp_path):
    root = tmp_path / 'UnicodeRoot'
    root.mkdir()
    (root / 'Café.txt').write_text('unicode')
    (root / 'keep.txt').write_text('keep')
    if not (root / 'Cafe\u0301.txt').exists():
        pytest.skip('A normalization-insensitive filesystem is required')
    with open_tar(fileobj=BytesIO(MutacompManager(root, exclude=[pattern]).read())) as archive:
        assert set(archive.getnames()) == {'keep.txt'}


def test_excluded_descendants_of_included_directories_are_not_archived(tmp_path):
    root = tmp_path / 'NestedExclusions'
    keep = root / 'keep'
    keep.mkdir(parents=True)
    (keep / 'included.txt').write_text('included')
    (keep / 'secret.txt').write_text('secret')
    with open_tar(fileobj=BytesIO(MutacompManager(root, exclude=['keep/secret.txt']).read())) as archive:
        names = archive.getnames()
    assert names == ['keep', 'keep/included.txt']
    assert len(names) == len(set(names))


@pytest.mark.parametrize(('value', 'microsecond', 'hour'), [
    ('2026-12-08T12:00:20Z', 0, 12),
    ('2026-12-08T12:00:20.8Z', 800000, 12),
    ('2026-12-08T12:00:20.80Z', 800000, 12),
    ('2026-12-08T12:00:20.1234567Z', 123456, 12),
    ('2026-12-08T12:00:20.0000001Z', 0, 12),
    ('2026-12-08T12:00:20.123456789+02:00', 123456, 10),
    ('2026-12-08T04:00:20.123456789-04:00', 123456, 8),
    ('2026-12-08T12:00:20.1234567+0000', 123456, 12),
    ('2026-12-08T04:00:20.123456789-0400', 123456, 8),
    ('2026-12-08T12:00:20+0000', 0, 12),
    ('2026-12-08T12:00:20z', 0, 12),
    ('2026-12-08T12:00:20.123456789z', 123456, 12),
])
def test_api_timestamps_accept_arbitrary_fractional_precision(value, microsecond, hour):
    timestamp = when(value)
    assert timestamp.microsecond == microsecond
    assert timestamp.hour == hour
    assert timestamp.tzinfo == timezone.utc


def test_windows_directory_symlink_tag_is_not_a_junction():
    symlink = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA000000C)
    junction = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
    assert _is_windows_reparse_directory(symlink) is False
    assert _is_windows_reparse_directory(junction) is True


@pytest.mark.parametrize('excluded', [False, True])
def test_windows_directory_junction_is_rejected_or_excluded(excluded, tmp_path, monkeypatch):
    root = tmp_path / 'JunctionRoot'
    junction = root / 'junction'
    junction.mkdir(parents=True)
    (junction / 'outside.txt').write_text('outside')
    original_lstat = Path.lstat

    def fake_lstat(self):
        info = original_lstat(self)
        if self == junction:
            return SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return info

    monkeypatch.setattr(Path, 'lstat', fake_lstat)
    visited = []
    original_scandir = os.scandir
    def recording_scandir(path='.'):
        visited.append(Path(path))
        return original_scandir(path)
    monkeypatch.setattr(os, 'scandir', recording_scandir)
    manager = MutacompManager(root, exclude=['junction/'] if excluded else None)
    if excluded:
        with open_tar(fileobj=BytesIO(manager.read())) as archive:
            assert archive.getnames() == []
        assert junction not in visited
    else:
        with pytest.raises(StateError, match='junction'):
            manager.read()


def test_excluded_directories_are_not_traversed(tmp_path, monkeypatch):
    root = tmp_path / 'PrunedRoot'
    ignored = root / 'ignored'
    keep = root / 'keep'
    ignored.mkdir(parents=True)
    keep.mkdir()
    (ignored / 'secret.txt').write_text('secret')
    (keep / 'included.txt').write_text('included')
    visited = []
    original_scandir = os.scandir
    def recording_scandir(path='.'):
        visited.append(Path(path))
        return original_scandir(path)
    monkeypatch.setattr(os, 'scandir', recording_scandir)
    with open_tar(fileobj=BytesIO(MutacompManager(root, exclude=['ignored/']).read())) as archive:
        assert set(archive.getnames()) == {'keep', 'keep/included.txt'}
    assert ignored not in visited


def test_windows_reparse_entry_reported_as_file_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / 'ReparseRoot'
    root.mkdir()
    junction = root / 'junction'
    monkeypatch.setattr(os, 'walk', lambda *_args, **_kwargs: iter([(str(root), [], ['junction'])]))
    original_lstat = Path.lstat
    monkeypatch.setattr(Path, 'lstat', lambda self: (
        SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        if self == junction else original_lstat(self)
    ))
    with pytest.raises(StateError, match='junction'):
        MutacompManager(root).read()


@pytest.mark.parametrize('mode', ['file', 'header', 'padding'])
def test_state_size_limit_includes_archive_overhead(tmp_path, mode):
    """A configured cap includes tar headers and final padding as well as file bytes."""
    if mode != 'padding':
        (tmp_path / 'data').write_bytes(b'x' * (1024 if mode == 'file' else 0))
    with pytest.raises(StateError):
        MutacompManager(tmp_path, settings=Settings(max_artifact_bytes=128)).read()


def test_hardlinked_state_files_are_counted_once(tmp_path):
    """Hardlinks share one tar payload and must not trigger the artifact cap twice."""
    first = tmp_path / 'first'
    second = tmp_path / 'second'
    first.write_bytes(b'x' * 60000)
    os.link(first, second)
    unconstrained = MutacompManager(tmp_path, settings=Settings(max_artifact_bytes=150000)).read()
    state = MutacompManager(tmp_path, settings=Settings(max_artifact_bytes=len(unconstrained))).read()
    assert state == unconstrained
    with open_tar(fileobj=BytesIO(state)) as archive:
        members = {member.name: member for member in archive.getmembers()}
    assert members['first'].isreg()
    assert members['second'].islnk()
    assert members['second'].linkname == 'first'


@pytest.mark.parametrize('native', [False, True])
def test_special_file_is_not_uploaded(tmp_path, monkeypatch, native):
    """Prevent special files from blocking state reads, including hosts without mkfifo."""
    pipe = tmp_path / 'pipe'
    if native:
        if not hasattr(os, 'mkfifo'):
            pytest.skip('Named pipes unavailable')
        os.mkfifo(pipe)
    else:
        pipe.touch()
        original_lstat = Path.lstat
        def lstat(path):
            info = original_lstat(path)
            return os.stat_result((stat.S_IFIFO, *info[1:])) if path == pipe else info
        monkeypatch.setattr(Path, 'lstat', lstat)
    with pytest.raises(StateError, match='unsupported special file'):
        MutacompManager(tmp_path).read()


@pytest.mark.parametrize('state', ['not bytes', b'oversized'])
def test_invalid_explicit_state_fails_before_auth_or_network(state, configured, api_stub):
    configured.settings.max_artifact_bytes = 3
    with pytest.raises(StateError):
        configured.get(state)
    assert not api_stub.requests


@pytest.mark.parametrize('stage', ['auth', 'upload', 'provisioning', 'provisioning_poll'])
def test_cancellation_during_allocation_cleans_known_resources(stage, configured, api_stub):
    """Prevent cancellation during provisioning polls from returning a live allocation."""
    token = SimpleToken()
    path = {
        'auth': '/v1/auth/check', 'upload': '/v1/artifacts', 'provisioning': '/v1/isolates',
        'provisioning_poll': '/v1/isolates/' + api_stub.isolate_id,
    }[stage]
    if stage == 'provisioning_poll':
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json={
            'id': api_stub.isolate_id, 'status': 'provisioning', 'expires_at': '2099-01-01T00:00:00Z',
        })
    def reply(request):
        token.cancel()
        if stage == 'auth':
            return httpx.Response(200, json={'valid': True, 'scopes': ['read', 'execute']})
        if stage == 'upload':
            return httpx.Response(201, json={'id': api_stub.artifact_id, 'sha256': hashlib.sha256(request.content).hexdigest()})
        return httpx.Response(200 if stage == 'provisioning_poll' else 202, json={
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id,
            'status': 'ready' if stage == 'provisioning_poll' else 'provisioning', 'expires_at': '2099-01-01T00:00:00Z',
        })
    api_stub.routes['GET' if stage in ('auth', 'provisioning_poll') else 'POST', path] = reply
    with pytest.raises(OperationCancelledError):
        configured.get(b'state', token=token)
    deleted = [r.url.path for r in api_stub.requests if r.method == 'DELETE']
    assert deleted == ([] if stage == 'auth' else ['/v1/' + ('artifacts/' + api_stub.artifact_id if stage == 'upload' else 'isolates/' + api_stub.isolate_id)])


def test_failed_cleanup_preserves_original_allocation_error(configured, api_stub, monkeypatch):
    """Prevent a failed cleanup from masking allocation failure or leaking its HTTP client."""
    clients = []
    def api(*args, **kwargs):
        instance = API(*args, **kwargs)
        clients.append(instance._client)
        return instance
    monkeypatch.setattr('mutacomp.manager.API', api)
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(409)
    api_stub.routes['DELETE', '/v1/artifacts/' + api_stub.artifact_id] = lambda _request: httpx.Response(503)
    try:
        with pytest.raises(APIError) as caught:
            configured.get(b'state')
        assert caught.value.status_code == 409
        assert len(clients) == 1
        assert clients[0].is_closed
    finally:
        for client in clients:
            client.close()


def test_provisioning_cannot_switch_isolate_identity(configured, api_stub):
    api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json={'id': api_stub.isolate_id, 'status': 'provisioning', 'expires_at': '2099-01-01T00:00:00Z'})
    api_stub.routes['GET', '/v1/isolates/' + api_stub.isolate_id] = lambda _request: httpx.Response(200, json={'id': str(uuid4()), 'status': 'ready'})
    with pytest.raises(ProtocolError):
        configured.get(b'state')


@pytest.mark.parametrize('kind', ['expired', 'wrong_id'])
def test_invalid_lease_is_not_silently_used(kind, configured, api_stub):
    """Reject invalid lease data without racing renewal failure against scope entry."""
    configured.settings.renew_interval = 0.01
    if kind == 'expired':
        headers = {'Date': format_datetime(datetime.now(timezone.utc), usegmt=True)}
        expired = {
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id, 'status': 'ready', 'expires_at': '2000-01-01T00:00:00Z',
        }
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, headers=headers, json=expired)
        api_stub.routes['GET', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(200, headers=headers, json=expired)
        api_stub.routes['POST', f'/v1/isolates/{api_stub.isolate_id}/renew'] = lambda _request: httpx.Response(409, json={'detail': 'Isolate is no longer renewable'})
        with pytest.raises(InfrastructureError) as caught:
            configured.get(b'state')
        assert isinstance(caught.value, IsolateUnavailableError)
    else:
        with configured.scope as isolate:
            api_stub.routes['POST', '/v1/isolates/' + api_stub.isolate_id + '/renew'] = lambda _request: httpx.Response(200, json={'id': str(uuid4()), 'expires_at': '2099-01-01T00:00:00Z'})
            assert isolate._lease.stop.wait(2)
            with pytest.raises(ProtocolError):
                isolate.run('work')


@pytest.mark.parametrize('header', ['garbage', 'Wed, 21 Oct 2026 12:00:00', 'Fri, 31 Dec 9999 23:59:59 GMT'])
def test_invalid_http_date_is_a_protocol_error(header):
    now = time.perf_counter()
    with pytest.raises(ProtocolError):
        Reply(b'', {'date': header}, now, now, now, now).deadline(datetime.now(timezone.utc))


def test_http_date_rounding_cannot_overestimate_remote_lease():
    """Prevent clock skew from expiring live leases or extending them past server expiry."""
    current = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)
    deadline = Reply(b'', {'date': format_datetime(current)}, 100, 100, 100, 100).deadline(current + timedelta(seconds=60))
    assert deadline == 159


def test_reply_watchdog_deadline_uses_the_latest_server_clock_bound():
    current = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)
    reply = Reply(b'', {'date': format_datetime(current)}, 100, 100.7, 100.7, 100)
    expiry = current + timedelta(seconds=0.05)
    assert reply.deadline(expiry) == pytest.approx(99.05)
    assert reply.watchdog_deadline(expiry) == pytest.approx(100.75)


def test_reply_deadlines_without_a_server_date_use_the_current_clock(monkeypatch):
    current = datetime(2026, 10, 21, 12, 0, tzinfo=timezone.utc)

    class FrozenDate(datetime):
        @classmethod
        def now(cls, tz=None):
            return current.astimezone(tz) if tz is not None else current.replace(tzinfo=None)

    monkeypatch.setattr(api_module, 'datetime', FrozenDate)
    monkeypatch.setattr(api_module.time, 'perf_counter', lambda: 500.0)
    reply = Reply(b'', {}, 10, 490, 490, 10)
    expiry = current + timedelta(seconds=30)
    assert reply.deadline(expiry) == pytest.approx(530.0)
    assert reply.watchdog_deadline(expiry) == pytest.approx(530.0)


@pytest.mark.parametrize(('date_change', 'received_at', 'event_upper'), [
    (0, 100.55, 111.67), (1, 101.65, 111.67), (2, 101.85, 111.52),
    (-1, 101.65, 114.32), (10, 101.65, 103.32),
])
def test_renewal_retains_the_tightest_compatible_bound_for_remote_events(date_change, received_at, event_upper):
    first_date = datetime(2026, 12, 8, 12, 0, 20, tzinfo=timezone.utc)
    first = ServerClock(first_date, 100, 100)
    latest = ServerClock(first_date + timedelta(seconds=date_change), received_at, received_at)
    clock = latest.with_earlier_observation(first)
    event = first_date + timedelta(seconds=11.67)
    assert clock.event_upper_bound(event) == pytest.approx(event_upper)
    assert clock.deadline_bounds(event) == latest.deadline_bounds(event)
    if date_change == 1:
        reply = Reply(b'', {'date': format_datetime(first_date + timedelta(seconds=11))}, 111.80, 111.82, 111.82, 111.80)
        assert reply.event_observed_by(event.isoformat(), clock) == pytest.approx(111.67)


@pytest.mark.parametrize('another_renewal', [False, True])
def test_a_fresh_date_after_a_stale_renewal_keeps_the_earlier_event_bound(another_renewal):
    first_date = datetime(2026, 12, 8, 12, 0, 20, tzinfo=timezone.utc)
    first = ServerClock(first_date, 100, 100)
    stalled = ServerClock(first_date + timedelta(seconds=8), 110.99, 110.99).with_earlier_observation(first)
    clock = stalled
    if another_renewal:
        clock = ServerClock(first_date + timedelta(seconds=11), 111.65, 111.65).with_earlier_observation(stalled)
    event = first_date + timedelta(seconds=31.67)
    reply = Reply(b'', {'date': format_datetime(first_date + timedelta(seconds=31))}, 131.80, 131.82, 131.82, 131.80)
    assert reply.event_observed_by(event.isoformat(), clock) == pytest.approx(131.67)


def test_exact_explicit_state_is_uploaded(configured, api_stub):
    configured.settings.max_artifact_bytes = 3
    isolate = configured.get(b'abc')
    try:
        upload = next(request for request in api_stub.requests if request.url.path == '/v1/artifacts')
        assert upload.content == b'abc'
    finally:
        isolate.kill()


@pytest.mark.parametrize('command', ['', ' ', 'x\0y', pytest.param('x' * 65537, id='too-long'), None])
def test_invalid_command_does_not_contact_command_api(command, configured, api_stub):
    """Reject invalid commands without overflowing Windows environment limits in pytest metadata."""
    with configured.scope as isolate:
        count = len(api_stub.requests)
        with pytest.raises(ValueError, match='Command must'):
            isolate.run(command)
        assert len(api_stub.requests) == count


def test_command_at_exact_length_limit_is_accepted(configured, api_stub):
    command = 'x' * 65536
    with configured.scope as isolate:
        assert isolate.run(command).success
    submitted = [json.loads(request.content)['command'] for request in api_stub.requests if request.url.path.endswith('/commands')]
    assert submitted == [command]


@pytest.mark.parametrize('body', [[], [{}, {}], [{'id': 'bad'}], [{'id': None}], [{'status': 'running', 'result': {}}]])
def test_command_result_envelope_is_strict(body, configured, api_stub):
    for row in body:
        row.setdefault('id', api_stub.command_id)
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: httpx.Response(200, json=body)
    with configured.scope as isolate, pytest.raises(ProtocolError):
        isolate.run('work')


def test_failed_cancellation_does_not_replace_original_poll_failure(configured, api_stub):
    api_stub.routes['POST', '/v1/commands/results'] = lambda _request: httpx.Response(200, json=[])
    api_stub.routes['POST', '/v1/commands/cancel'] = lambda _request: httpx.Response(409)
    with configured.scope as isolate, pytest.raises(ProtocolError):
        isolate.run('work')


@pytest.mark.parametrize('mode', ['pending', 'failed', 'obsolete', 'unknown', 'wrong_id'])
def test_snapshot_waiting_and_failures_are_bounded(mode, configured, api_stub):
    """Prevent a long poll pause from overrunning the snapshot completion budget."""
    configured.settings.operation_timeout = 0.02
    if mode == 'pending':
        configured.settings.poll_interval = 60
    api_stub.routes['GET', '/v1/operations/' + api_stub.operation_id] = lambda _request: httpx.Response(200, json={
        'id': str(uuid4()) if mode == 'wrong_id' else api_stub.operation_id, 'status': mode,
    })
    expected = OperationTimeoutError if mode == 'pending' else IsolateUnavailableError if mode in ('failed', 'obsolete') else ProtocolError
    with configured.scope as isolate, ThreadPoolExecutor(max_workers=1) as pool:
        snapshot = pool.submit(isolate.read)
        try:
            with pytest.raises(expected):
                snapshot.result(timeout=2)
        finally:
            isolate._lease.stop.set()


@pytest.mark.parametrize('phase', ['before', 'submission', 'between'])
def test_package_installation_canceled_before_launch(phase, configured, api_stub):
    """Prevent cancellation between packages or during submission from being reported as a pip failure."""
    checks = 0
    token = SimpleToken()
    if phase == 'before':
        token.cancel()
    elif phase == 'submission':
        def check_token():
            nonlocal checks
            checks += 1
            return checks > 1
        token = ConditionToken(check_token, caching=False, suppress_exceptions=False)
    else:
        def complete(_request):
            token.cancel()
            return result(api_stub)
        api_stub.routes['POST', '/v1/commands/results'] = complete
    with configured.scope as isolate:
        with pytest.raises(InterruptedInstallationError):
            isolate.install('package', 'next-package', token=token)
        if phase == 'submission':
            assert checks == 2
        for package in ('', ' ', 'bad\0package'):
            with pytest.raises(ValueError, match='Package names'):
                isolate.install(package)
        assert sum(r.url.path.endswith('/commands') for r in api_stub.requests) == (0 if phase in ('before', 'submission') else 1)


@pytest.mark.parametrize('mutation', ['wrong_computer', 'huge_score', 'invalid_time', 'wrong_name', 'missing_row', 'deep_json'])
def test_benchmark_boundary_errors_are_metadata_errors(mutation, configured, api_stub):
    """Prevent malformed or deeply nested benchmark JSON from escaping MetadataError or poisoning commands."""
    row = {'computer_id': api_stub.computer_id, 'benchmark_name': 'single_core', 'number': 1,
           'created_at': '2026-10-21T12:00:00Z', 'benchmarker_version': '1.0.0'}
    if mutation == 'wrong_computer':
        row['computer_id'] = str(uuid4())
    elif mutation == 'huge_score':
        row['number'] = 10 ** 400
    elif mutation == 'invalid_time':
        row['created_at'] = 'yesterday'
    elif mutation == 'wrong_name':
        row['benchmark_name'] = 42
    response = (
        httpx.Response(200, content=b'[' * 10000 + b'0' + b']' * 10000)
        if mutation == 'deep_json' else httpx.Response(200, json=[None if mutation == 'missing_row' else row])
    )
    api_stub.routes['GET', '/v1/computers/' + api_stub.computer_id + '/benchmark-results'] = lambda _request: response
    with configured.scope as isolate:
        with pytest.raises(MetadataError):
            isolate.get_benchmarks()
        assert isolate.run('work').success


def test_expired_lease_unblocks_callers(configured, api_stub):
    with configured.scope as isolate:
        api_stub.routes['GET', f'/v1/isolates/{api_stub.isolate_id}'] = lambda _request: httpx.Response(200, json={
            'id': api_stub.isolate_id, 'status': 'destroying',
        })
        isolate._lease.deadline = time.perf_counter() - 1
        assert isolate._lease.stop.wait(2)
        with pytest.raises(InfrastructureError) as caught:
            isolate.read()
        assert isinstance(caught.value, IsolateUnavailableError)


@pytest.mark.parametrize('cleanup', ['explicit', 'garbage_collection', 'kill'])
def test_remote_cleanup_failure_closes_local_resources(cleanup, configured, api_stub):
    """Prevent leaks or swallowed explicit DELETE errors while destructors suppress cleanup failures."""
    isolate = configured.get(b'state')
    lease = isolate._lease
    client, thread = isolate._api._client, lease.thread
    reference = weakref.ref(isolate)
    route = ('DELETE', '/v1/isolates/' + api_stub.isolate_id)
    api_stub.routes[route] = lambda _request: httpx.Response(409)
    try:
        if cleanup == 'explicit':
            isolate.__del__()
        elif cleanup == 'kill':
            with pytest.raises(APIError) as caught:
                isolate.kill()
            assert caught.value.status_code == 409
            isolate.kill()
            with pytest.raises(APIError) as cached:
                lease.delete()
            assert cached.value is not caught.value
            assert cached.value.status_code == 409
        else:
            del isolate
            gc.collect()
            assert reference() is None
        assert client.is_closed
        assert not thread.is_alive()
        assert lease._delete_error is not None
        assert lease._delete_error.__traceback__ is None
        assert sum(r.method == 'DELETE' for r in api_stub.requests) == 1
    finally:
        survivor = reference()
        if survivor is not None and not client.is_closed:
            api_stub.routes[route] = lambda _request: httpx.Response(202)
            survivor.kill()


@pytest.mark.parametrize('operation', ['metadata', 'snapshot'])
def test_close_waits_for_inflight_reads(operation, configured, api_stub):
    """Prevent closing HTTPX while a metadata or snapshot operation still needs the client."""
    started, release, deleted = threading.Event(), threading.Event(), threading.Event()
    def benchmarks(_request):
        started.set()
        assert release.wait(3)
        return httpx.Response(200, json=[] if operation == 'metadata' else {
            'id': api_stub.operation_id, 'status': 'completed', 'artifact_id': api_stub.artifact_id,
        })
    def delete(_request):
        deleted.set()
        return httpx.Response(202)
    path = '/v1/computers/' + api_stub.computer_id + '/benchmark-results' if operation == 'metadata' else '/v1/operations/' + api_stub.operation_id
    api_stub.routes['GET', path] = benchmarks
    api_stub.routes['DELETE', '/v1/isolates/' + api_stub.isolate_id] = delete
    isolate = configured.get(b'state')
    with ThreadPoolExecutor(max_workers=2) as pool:
        reading = pool.submit(isolate.get_benchmarks if operation == 'metadata' else isolate.read)
        assert started.wait(2)
        closing = pool.submit(isolate.kill)
        try:
            assert deleted.wait(2)
            with pytest.raises(FutureTimeout):
                closing.result(timeout=0.05)
            assert not isolate._api._client.is_closed
        finally:
            release.set()
        output = reading.result(timeout=2)
        if operation == 'metadata':
            assert output.single_core is None
        else:
            assert output == api_stub.content
        closing.result(timeout=2)
    assert isolate._api._client.is_closed


def test_excluded_file_is_not_archived(tmp_path):
    (tmp_path / 'secret').write_text('never upload')
    with open_tar(fileobj=BytesIO(MutacompManager(tmp_path, exclude=['secret']).read())) as archive:
        assert archive.getnames() == []


@pytest.mark.parametrize('bound', ['interval', 'lease'])
def test_lease_renewal_deadline_is_independent_of_result_poll_interval(bound, configured, api_stub):
    """Prevent slow polling or a long renew interval from missing initial or renewed short leases."""
    configured.settings.poll_interval = 1
    configured.settings.renew_interval = 0.01 if bound == 'interval' else 30
    def payload():
        return {
            'id': api_stub.isolate_id, 'computer_id': api_stub.computer_id, 'status': 'ready',
            'expires_at': (datetime.now(timezone.utc) + timedelta(seconds=0.6)).isoformat(),
        }
    if bound == 'lease':
        api_stub.routes['POST', '/v1/isolates'] = lambda _request: httpx.Response(202, json=payload())
    renewed = threading.Event()
    count = 0
    def renew(_request):
        nonlocal count
        count += 1
        if count == 2:
            renewed.set()
        return httpx.Response(200, json=payload())
    api_stub.routes['POST', '/v1/isolates/' + api_stub.isolate_id + '/renew'] = renew
    with configured.scope:
        assert renewed.wait(2)
